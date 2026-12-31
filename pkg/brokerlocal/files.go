package brokerlocal

// File downloads in the ceiling (api/cddl/broker-local.cddl,
// docs/design/25-files.md#broker-local-state-downloads-are-reads).
//
// Three optional ceiling fields, all absent on every record written before file support:
//
//   - files: a tier level; absent ranks as read. read allows downloads; allow means downloads and, later, uploads;
//     deny turns downloads off. A download is a read of the account the connection's access and ops already let
//     calls read, so a ceiling that says nothing about files allows them (otherwise a connection adopted with the
//     default ceiling would issue handles it could never redeem); an upload writes bytes and needs allow, set locally.
//   - max_file_bytes: the decoded cap of one download. The broker enforces the smaller of it and the manifest's
//     files.max_bytes, so absent means the manifest's max_bytes, and a value above it allows no more than it.
//     Never above MaxFileBytes (100 MiB).
//   - file_hosts: extra redirect targets (a self-hosted server's object store), always cred: none, never a first
//     hop, set by the local operator. Absent means none.
//
// Narrowing (the gateway may narrow over the tunnel; only the local operator widens): files by tier rank, absent
// as read (so deny after absent narrows, absent after deny widens, allow after absent widens); max_file_bytes
// smaller or equal, absent ranking as the manifest's max_bytes, the largest value it can stand for (so absent after
// a value is a widening and a value after absent is narrowing); file_hosts a subset by fence coverage
// (EntryCovers), absent as empty. Clipping to the creation cap takes the minimum of each.
//
// When files are off (the narrower or clipped ceiling allows no downloads), max_file_bytes allows nothing and is
// ignored: any value, or none, narrows, and Clip keeps the proposal's as it is (no clipping, no fill from the
// cap). file_hosts keep the subset rule even then, so the gateway can't stage a redirect target for the day the
// local operator turns files on.

import (
	"errors"
	"slices"
)

// A gateway before file support decodes connection records and settings strictly and refuses the file fields. A gateway
// with file support announces Welcome.file_protocol (grant.FileProtocol); until the gateway of its session does, a
// broker sends no change outcome whose object carries file fields and puts none in by a local change (HasFileFields,
// CodeGatewayUpgradeNeeded); one that only narrows fields already there goes through. Upgrade order: every gateway instance first, then brokers.

// CodeGatewayUpgradeNeeded refuses a local change that would put file fields into a record or the settings, or widen
// one that has them, while the broker's gateway doesn't announce the file protocol. It is a local refusal only, never a ChangeOutcome code.
const CodeGatewayUpgradeNeeded = "gateway_upgrade_needed"

// HasFileFields reports whether c carries any file field, which a gateway before file support can't decode.
func HasFileFields(c Ceiling) bool {
	return c.Files != "" || c.MaxFileBytes != nil || c.FileHosts != nil
}

// MaxFileBytes is the largest max_file_bytes (100 MiB, decoded).
const MaxFileBytes = 100 << 20

// MaxFileHosts bounds file_hosts.
const MaxFileHosts = 16

// validateFiles checks the ceiling's file fields: a known tier level when present, max_file_bytes at most
// MaxFileBytes, and file_hosts absent or 1..MaxFileHosts valid, distinct fence entries.
func validateFiles(field string, c Ceiling) error {
	if c.Files != "" && tierRank(c.Files) == 0 {
		return invalid(field+".files", "unknown level")
	}
	if c.MaxFileBytes != nil && *c.MaxFileBytes > MaxFileBytes {
		return invalid(field+".max_file_bytes", "above %d", MaxFileBytes)
	}
	if c.FileHosts != nil {
		if len(c.FileHosts) == 0 || len(c.FileHosts) > MaxFileHosts {
			return invalid(field+".file_hosts", "must be absent or 1..%d entries", MaxFileHosts)
		}
		for i, e := range c.FileHosts {
			if ValidateFenceEntry(e) != nil {
				return invalid(field+".file_hosts", "invalid entry")
			}
			if slices.ContainsFunc(c.FileHosts[:i], func(o FenceEntry) bool { return sameEntry(o, e) }) {
				return invalid(field+".file_hosts", "duplicate entry")
			}
		}
	}
	return nil
}

func sameEntry(a, b FenceEntry) bool { return sameOrigin(a, b) && a.PathPrefix == b.PathPrefix }

// FilesLevel returns the ceiling's files level, read when absent (DefaultFilesLevel).
func FilesLevel(c Ceiling) string {
	if c.Files == "" {
		return DefaultFilesLevel
	}
	return c.Files
}

// DefaultFilesLevel is the files level of a ceiling that sets none: downloads on, uploads off.
const DefaultFilesLevel = TierRead

// FilesAllowRead reports whether the ceiling allows downloads (files read or allow).
func FilesAllowRead(c Ceiling) bool { return tierRank(FilesLevel(c)) >= tierRank(TierRead) }

// FilesAllowUpload reports whether the ceiling allows uploads (files allow; 25 Uploads).
func FilesAllowUpload(c Ceiling) bool { return tierRank(FilesLevel(c)) >= tierRank(TierAllow) }

// EffectiveFileBytes is the decoded cap the broker enforces for a connection whose manifest declares
// manifestMax (files.max_bytes after its default): the smaller of max_file_bytes (absent: manifestMax),
// manifestMax and MaxFileBytes. It is 0 when the ceiling allows no downloads.
func EffectiveFileBytes(c Ceiling, manifestMax uint64) uint64 {
	if !FilesAllowRead(c) {
		return 0
	}
	n := min(manifestMax, MaxFileBytes)
	if c.MaxFileBytes != nil {
		n = min(n, *c.MaxFileBytes)
	}
	return n
}

// filesNarrowing reports whether next's file fields are narrower than or equal to prev's; field names the first
// offending one.
func filesNarrowing(prev, next Ceiling) (bool, string) {
	switch {
	case tierRank(FilesLevel(next)) > tierRank(FilesLevel(prev)):
		return false, "files"
	case FilesAllowRead(next) && !fileBytesNarrowing(prev.MaxFileBytes, next.MaxFileBytes):
		return false, "max_file_bytes"
	case !fileHostsNarrowing(prev.FileHosts, next.FileHosts):
		return false, "file_hosts"
	}
	return true, ""
}

// fileBytesNarrowing: absent stands for the manifest's max_bytes, which a present value can never exceed in
// effect (EffectiveFileBytes), so any value narrows absent and absent never narrows a value.
func fileBytesNarrowing(prev, next *uint64) bool {
	switch {
	case next == nil:
		return prev == nil
	case prev == nil:
		return true
	}
	return *next <= *prev
}

// fileHostsNarrowing: every entry of next is covered by an entry of prev; absent is empty.
func fileHostsNarrowing(prev, next []FenceEntry) bool {
	for _, n := range next {
		if !slices.ContainsFunc(prev, func(p FenceEntry) bool { return EntryCovers(p, n) }) {
			return false
		}
	}
	return true
}

// clipFiles sets out's file fields to the minimum of the proposal's and the cap's: the lower files level (absent
// as read; the proposal's own spelling when it is the lower), the smaller max_file_bytes (absent as the manifest's,
// so the present one wins; the proposal's unchanged when the result allows no downloads), and the proposal's file
// hosts that a cap entry covers (absent when none).
func clipFiles(out *Ceiling, proposal, limit Ceiling) {
	lvl := minByRank(FilesLevel(proposal), FilesLevel(limit), tierRank)
	out.Files, out.MaxFileBytes, out.FileHosts = lvl, nil, nil
	if lvl == FilesLevel(proposal) {
		out.Files = proposal.Files // keeps an absent level absent
	}
	switch {
	case !FilesAllowRead(*out):
		if proposal.MaxFileBytes != nil {
			n := *proposal.MaxFileBytes
			out.MaxFileBytes = &n
		}
	case proposal.MaxFileBytes != nil && limit.MaxFileBytes != nil:
		n := min(*proposal.MaxFileBytes, *limit.MaxFileBytes)
		out.MaxFileBytes = &n
	case proposal.MaxFileBytes != nil:
		n := *proposal.MaxFileBytes
		out.MaxFileBytes = &n
	case limit.MaxFileBytes != nil:
		n := *limit.MaxFileBytes
		out.MaxFileBytes = &n
	}
	for _, e := range proposal.FileHosts {
		if slices.ContainsFunc(limit.FileHosts, func(l FenceEntry) bool { return EntryCovers(l, e) }) {
			out.FileHosts = append(out.FileHosts, e)
		}
	}
}

// WithinCap reports whether ceiling c allows no more than the creation cap limit in any field: CeilingNarrowing
// from the cap, so a ceiling with files off is within the cap whatever its max_file_bytes. An invalid c is not
// within.
func WithinCap(limit, c Ceiling) bool {
	ok, _ := CeilingNarrowing(limit, c)
	return ok
}

// WiderThanCap reports whether ceiling c allows more than the creation cap limit in any field. Only what c allows counts: how
// its ops are written and root_principals the cap doesn't restrict don't. Downloads without max_file_bytes (absent files is
// read) are compared at the size in effect, at most manifestMax: otherwise every connection added locally with the default
// ceiling would be wider than the join cap's 25 MiB however small the manifest's size.
func WiderThanCap(limit, c Ceiling, manifestMax uint64) bool {
	if c.MaxFileBytes == nil && FilesAllowRead(c) {
		n := EffectiveFileBytes(c, manifestMax)
		c.MaxFileBytes = &n
	}
	return !WithinCap(limit, c)
}

// sameFiles reports whether two ceilings' file fields are identical (absent differs from any value).
func sameFiles(a, b Ceiling) bool {
	if a.Files != b.Files || (a.MaxFileBytes == nil) != (b.MaxFileBytes == nil) ||
		(a.MaxFileBytes != nil && *a.MaxFileBytes != *b.MaxFileBytes) || (a.FileHosts == nil) != (b.FileHosts == nil) {
		return false
	}
	return slices.EqualFunc(a.FileHosts, b.FileHosts, sameEntry)
}

// ErrFilesDenied: the ceiling doesn't allow downloads.
var ErrFilesDenied = errors.New("brokerlocal: the ceiling does not allow file downloads")

// CheckFileStep is step 6 (ceiling) for a file step (25 Grant and verification): the ceiling allows files, the
// grant's decoded cap maxb is within EffectiveFileBytes, and its redirects redir within the manifest's max_hops.
// A failure is refused as ceiling_denied; the error names the field, never a value.
func CheckFileStep(c Ceiling, manifestMax uint64, manifestHops int, maxb, redir uint64) error {
	switch {
	case !FilesAllowRead(c):
		return ErrFilesDenied
	case maxb > EffectiveFileBytes(c, manifestMax):
		return errors.New("brokerlocal: lim.maxb above the file cap")
	case manifestHops < 0 || redir > uint64(manifestHops):
		return errors.New("brokerlocal: lim.redir above the manifest's max_hops")
	}
	return nil
}
