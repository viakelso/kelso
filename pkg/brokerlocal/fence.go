package brokerlocal

import (
	"fmt"

	"viakelso.com/kelso/pkg/netguard"
)

// Fence matching semantics (06 Outbound, 09 Manifest). A FenceEntry holds a URL when scheme, host and port are
// equal and the path lies inside PathPrefix by netguard.PathWithin: a PathPrefix ending in "/" is a prefix at that
// boundary, any other PathPrefix is an exact path (the OAuth token URL). The query string is not part of the
// fence. A nil Port is the default https port; Port is never 443.

// ValidateFenceEntry checks one resolved fence entry: scheme "https", a lower-case host that passes
// netguard.CheckHost, a port in 1..65535 other than 443 (written as nil), and a path prefix that passes
// netguard.CheckPath.
func ValidateFenceEntry(e FenceEntry) error {
	if e.Scheme != "https" {
		return fmt.Errorf("brokerlocal: fence scheme must be https")
	}
	if _, err := netguard.CheckHost(e.Host); err != nil {
		return fmt.Errorf("brokerlocal: fence host: %w", err)
	}
	if e.Port != nil && (*e.Port == 0 || *e.Port == netguard.DefaultPort) {
		return fmt.Errorf("brokerlocal: fence port must be omitted for 443 and never 0")
	}
	if err := netguard.CheckPath(e.PathPrefix); err != nil {
		return fmt.Errorf("brokerlocal: fence path_prefix: %w", err)
	}
	return nil
}

// Mail fence schemes (ADR-0060): an IMAP server and a mail submission server, host and port only.
const (
	SchemeIMAP       = "imap"
	SchemeSubmission = "submission"
)

// IsMailScheme reports whether scheme is a mail fence scheme.
func IsMailScheme(scheme string) bool { return scheme == SchemeIMAP || scheme == SchemeSubmission }

// ValidateMailFenceEntry checks one resolved mail fence entry: scheme imap or submission, a lower-case host that
// passes netguard.CheckHost, an explicit port in 1..65535 and no path. A mail entry never holds an https URL
// (EntryHolds), and only a connection's own fence, never its file hosts, may carry one.
func ValidateMailFenceEntry(e FenceEntry) error {
	if !IsMailScheme(e.Scheme) {
		return fmt.Errorf("brokerlocal: mail fence scheme must be imap or submission")
	}
	if _, err := netguard.CheckHost(e.Host); err != nil {
		return fmt.Errorf("brokerlocal: fence host: %w", err)
	}
	if e.Port == nil || *e.Port == 0 || e.PathPrefix != "" {
		return fmt.Errorf("brokerlocal: a mail fence entry has a port and no path")
	}
	return nil
}

// MailEntryHolds reports whether a mail fence entry is exactly scheme, host and port.
func MailEntryHolds(e FenceEntry, scheme, host string, port uint16) bool {
	return IsMailScheme(e.Scheme) && e.Scheme == scheme && e.Host == host && e.Port != nil && *e.Port == port &&
		e.PathPrefix == ""
}

// FenceEntryOf returns the fence entry that holds exactly the scheme, host, port and path of t (a path ending in
// "/" becomes a prefix entry).
func FenceEntryOf(t netguard.Target) FenceEntry {
	e := FenceEntry{Scheme: "https", Host: t.Host, PathPrefix: t.Path}
	if t.Port != 0 {
		p := t.Port
		e.Port = &p
	}
	return e
}

func samePort(a, b *uint16) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sameOrigin(a, b FenceEntry) bool {
	return a.Scheme == b.Scheme && a.Host == b.Host && samePort(a.Port, b.Port)
}

// EntryHolds reports whether entry e holds the URL t.
func EntryHolds(e FenceEntry, t netguard.Target) bool {
	return e.Scheme == "https" && e.Host == t.Host && samePort(e.Port, portPtr(t.Port)) &&
		netguard.PathWithin(e.PathPrefix, t.Path)
}

func portPtr(p uint16) *uint16 {
	if p == 0 {
		return nil
	}
	return &p
}

// InFence reports whether some entry of a slot's fence holds the URL t (06 Verification order, step 10).
func InFence(entries []FenceEntry, t netguard.Target) bool {
	for _, e := range entries {
		if EntryHolds(e, t) {
			return true
		}
	}
	return false
}

// EntryCovers reports whether every URL that entry next holds, entry prev holds too: the same origin, and either
// prev is a prefix entry that next's path prefix extends, or both are the same exact path. An exact prev entry
// covers only itself ("/repos" exact never covers "/repos/acme"); see the report on the narrowing table.
func EntryCovers(prev, next FenceEntry) bool {
	if !sameOrigin(prev, next) {
		return false
	}
	return netguard.PathWithin(prev.PathPrefix, next.PathPrefix)
}

// fenceNarrowing reports whether every slot of next exists in prev and every entry of a slot in next is covered
// by an entry of the same slot in prev.
func fenceNarrowing(prev, next map[string][]FenceEntry) bool {
	for slot, entries := range next {
		old, ok := prev[slot]
		if !ok {
			return false
		}
		for _, n := range entries {
			covered := false
			for _, o := range old {
				if EntryCovers(o, n) {
					covered = true
					break
				}
			}
			if !covered {
				return false
			}
		}
	}
	return true
}
