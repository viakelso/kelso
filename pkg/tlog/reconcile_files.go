package tlog

// Reconciliation of file steps (docs/design/25-files.md#audit-and-receipts): a download's file step gets a
// receipt v3 naming the host of every hop, and the gateway's call entry carries a file object with the hosts and
// the hash of the bytes the broker streamed (sha256_source, which equals the receipt's respd). An upload step (25
// Uploads, Audit) gets a receipt v3 naming its one hop, whose rh binds the file through the upload digest, and the call
// entry's file object (direction "upload") lists the host of every upload step of the call. Its respd is the digest of
// the service's answer, not of the file, so it is not compared with the file object. ReconcileFiles compares the two
// for every v3 receipt the broker logged, after Reconcile matched receipts to entries by grant.

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"slices"
)

// File finding kinds.
const (
	// FindingFileMismatch: a file step's receipt (v3) is logged on an entry without a file object, or the entry's
	// hosts or sha256_source differ from the receipt's hosts or respd: the gateway described a download otherwise
	// than the broker executed it; or an upload step's receipt names a host the entry's upload file object doesn't
	// list.
	FindingFileMismatch = "file_mismatch"
	// FindingReceiptVersionUnknown: the export holds signed receipts of a version this verifier doesn't know. They
	// are skipped, with their grants, instead of stopping the comparison (25 Receipt v3); upgrade to compare them.
	FindingReceiptVersionUnknown = "receipt_version_unknown"
)

// FileObject is what reconciliation reads from the file object of a call entry (25 Audit and receipts): the hosts
// of the file step and the SHA-256 of the bytes the broker streamed, lower-case hex; for an upload (Direction
// "upload") the host of every upload step. Name, size and type are never compared here.
type FileObject struct {
	Direction    string   `json:"direction"`
	Hosts        []string `json:"hosts"`
	SHA256Source string   `json:"sha256_source"`
	Binding      string   `json:"binding"`
	// Unfinished marks the upload of a call whose gateway ended before the call did (12 Before a call): the entry was
	// written by another gateway, which knows neither hosts nor files. It counts only on an interrupted entry.
	Unfinished bool `json:"unfinished"`
	// interrupted says that the entry is one of those: outcome unknown, code CodeGatewayRestart.
	interrupted bool
}

// CodeGatewayRestart is the refusal code of a call whose gateway ended before it knew the outcome.
const CodeGatewayRestart = "gateway_restart"

// FileObject reads the file object of a checked call record; ok is false when it has none or doesn't parse. An entry with
// a content has the hosts and the digest there. Everything else is read from the entry alone, because it decides what
// reconciliation expects and must say the same after the content is deleted.
func (r Record) FileObject() (f FileObject, ok bool) {
	f, ok = parseFileObject(r.Entry)
	if r.Content == nil {
		return f, ok
	}
	c, has := parseFileObject(r.Content)
	f.Hosts, f.SHA256Source = c.Hosts, c.SHA256Source
	return f, ok || has
}

func parseFileObject(body []byte) (FileObject, bool) {
	var e struct {
		File   *FileObject `json:"file"`
		Result struct {
			Status string `json:"status"`
		} `json:"result"`
		Refusal struct {
			Code string `json:"code"`
		} `json:"refusal"`
	}
	if json.Unmarshal(body, &e) != nil || e.File == nil {
		return FileObject{}, false
	}
	e.File.interrupted = e.Result.Status == "unknown" && e.Refusal.Code == CodeGatewayRestart
	return *e.File, true
}

// FileCall is one gateway entry's file step as reconciliation compares it: the grant that carries the entry's
// receipt (the last one sent), every grant the entry lists (an upload's steps may be any of them), and the entry's
// file object, if any.
type FileCall struct {
	Seq    uint64
	Grant  []byte
	Grants [][]byte
	File   *FileObject
}

// FileDirectionUpload is the direction of an upload's file object.
const FileDirectionUpload = "upload"

func (c FileCall) upload() bool { return c.File != nil && c.File.Direction == FileDirectionUpload }

// unfinished reports whether the entry says rightly that it can't describe its file steps, falselyUnfinished that it says
// so and must not: it would excuse a gateway from describing any upload.
func (c FileCall) unfinished() bool { return c.upload() && c.File.Unfinished && c.File.interrupted }
func (c FileCall) falselyUnfinished() bool {
	return c.File != nil && c.File.Unfinished && !c.unfinished()
}

// UnfinishedFile is a file step the broker ran for a call whose gateway ended before the call did: the broker's word, with
// nothing of the gateway's to compare it with.
type UnfinishedFile struct {
	Grant   string   `json:"grant"` // hex gid
	Seq     uint64   `json:"seq"`
	Hosts   []string `json:"hosts,omitempty"`
	RespD   string   `json:"respd,omitempty"` // hex SHA-256 of the service's answer
	Outcome string   `json:"outcome"`
}

// UnfinishedFiles lists the file steps ReconcileFiles couldn't compare, in the receipts' order.
func UnfinishedFiles(calls []FileCall, receipts []FileReceipt) (out []UnfinishedFile) {
	seq := map[string]uint64{}
	for _, c := range calls {
		if c.unfinished() {
			for _, g := range append([][]byte{c.Grant}, c.Grants...) {
				seq[string(g)] = c.Seq
			}
		}
	}
	for _, r := range receipts {
		if s, ok := seq[string(r.Grant)]; ok {
			out = append(out, UnfinishedFile{Grant: hex.EncodeToString(r.Grant), Seq: s, Hosts: r.Hosts,
				RespD: hex.EncodeToString(r.RespD), Outcome: r.Outcome})
		}
	}
	return out
}

// UncomparedFile is a file step whose entry doesn't name the broker's receipt, as an honest gateway's when the answer was
// lost: a v4 receipt alone says neither hosts nor digests, so ReconcileFiles had nothing to compare.
type UncomparedFile struct {
	Grant   string `json:"grant"` // hex gid
	Seq     uint64 `json:"seq"`
	Outcome string `json:"outcome"`
}

// UncomparedFiles lists those file steps, in the receipts' order. Those of an entry that describes no file, or that says
// it is unfinished, are left to ReconcileFiles and UnfinishedFiles.
func UncomparedFiles(calls []FileCall, receipts []FileReceipt) (out []UncomparedFile) {
	byGrant := map[string]FileCall{}
	for _, c := range calls {
		for _, g := range append([][]byte{c.Grant}, c.Grants...) {
			if _, dup := byGrant[string(g)]; !dup {
				byGrant[string(g)] = c
			}
		}
	}
	for _, r := range receipts {
		if c, ok := byGrant[string(r.Grant)]; ok && r.Unopened && c.File != nil && !c.File.Unfinished {
			out = append(out, UncomparedFile{Grant: hex.EncodeToString(r.Grant), Seq: c.Seq, Outcome: r.Outcome})
		}
	}
	return out
}

// FileReceipt is the part of a file step's receipt reconciliation compares: a v3 receipt's own, or the opening's of a
// v4 one.
type FileReceipt struct {
	Grant   []byte
	Hosts   []string
	RespD   []byte
	Outcome string
	// Unopened marks a v4 receipt without its opening: nothing is known but that it is a file step.
	Unopened bool
}

// ReconcileFiles compares every v3 receipt with the entry that logged its grant (calls, as Reconcile matched
// them): the entry must carry a file object whose hosts equal the receipt's in order (a v3 receipt always names at
// least one), and for a receipt with outcome ok, whose sha256_source equals the receipt's respd. The entry is the
// audited party's own record, so an entry that leaves either out doesn't pass. An upload step's receipt
// may be on any grant of an entry whose file object is an upload: every host it names must be one the entry lists,
// whatever the outcome (a service that refused the file answered all the same). A v3 receipt on any grant of an
// entry without a file object is a mismatch too, opened or not, so a file step can't hide among the earlier grants of another call. A v3 receipt without an entry is
// already receipt_without_entry in Reconcile and isn't reported again. The upload of a call whose gateway ended before it
// (FileObject.Unfinished) has nothing to compare: UnfinishedFiles lists it. The same mark on any other entry is a mismatch,
// with or without a receipt. Findings are ordered by grant id.
func ReconcileFiles(calls []FileCall, receipts []FileReceipt) []Finding {
	byGrant := make(map[string]FileCall, len(calls))
	for _, c := range calls {
		if _, dup := byGrant[string(c.Grant)]; !dup {
			byGrant[string(c.Grant)] = c
		}
	}
	// Any other grant of an entry: an upload's steps are compared below; an earlier grant of a download (an earlier
	// attempt) isn't, as before; one of an entry without a file object is a file step the entry doesn't describe.
	earlier := map[string]FileCall{}
	for _, c := range calls {
		for _, g := range c.Grants {
			if _, last := byGrant[string(g)]; last {
				continue
			}
			if _, dup := earlier[string(g)]; !dup {
				earlier[string(g)] = c
			}
		}
	}
	var out []Finding
	for _, c := range calls {
		if c.falselyUnfinished() {
			out = append(out, Finding{Kind: FindingFileMismatch, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
		}
	}
	for _, r := range receipts {
		c, ok := byGrant[string(r.Grant)]
		if !ok {
			if c, ok = earlier[string(r.Grant)]; !ok || c.File != nil && !c.upload() {
				continue
			}
		}
		if c.unfinished() || c.falselyUnfinished() {
			continue
		}
		f := Finding{Kind: FindingFileMismatch, Grant: hex.EncodeToString(r.Grant), Seq: c.Seq}
		switch {
		case c.File == nil:
			out = append(out, f)
		case r.Unopened:
		case c.upload():
			if len(r.Hosts) == 0 || slices.ContainsFunc(r.Hosts, func(h string) bool { return !slices.Contains(c.File.Hosts, h) }) {
				out = append(out, f)
			}
		case !slices.Equal(c.File.Hosts, r.Hosts):
			out = append(out, f)
		case r.Outcome == "ok" && !sameHexHash(c.File.SHA256Source, r.RespD):
			out = append(out, f)
		case c.File.SHA256Source != "" && !sameHexHash(c.File.SHA256Source, r.RespD):
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return bytes.Compare([]byte(a.Grant), []byte(b.Grant)) })
	return out
}

func sameHexHash(h string, want []byte) bool {
	b, err := hex.DecodeString(h)
	return err == nil && len(b) == 32 && len(want) == 32 && subtle.ConstantTimeCompare(b, want) == 1
}
