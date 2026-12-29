package mailwire

import (
	"strings"
)

// Connection settings the verb gate reads (32 Settings). They are connection config: fence-shaping, widened only by
// the local operator or with an owner confirmation.
const (
	// ConfigFolders is the folder limit: comma-separated entries, each a folder name or a prefix ending in "*"
	// ("INBOX, Archive/*"); "*" or no value allows every folder.
	ConfigFolders = "folders"
	// ConfigFrom lists the addresses the connection may send as, comma-separated. Without it, the login when the
	// login is an address.
	ConfigFrom = "from"
	// ConfigLogin is the account's login name.
	ConfigLogin = "login"
)

// Limit is a parsed folder limit.
type Limit struct {
	all      bool
	exact    []string
	prefixes []string
}

// ParseLimit parses a folder limit (ConfigFolders). An entry that is not a folder name (before its "*") is an error.
func ParseLimit(s string) (Limit, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return Limit{all: true}, nil
	}
	var l Limit
	for e := range strings.SplitSeq(s, ",") {
		e = strings.TrimSpace(e)
		if p, ok := strings.CutSuffix(e, "*"); ok {
			if p == "" {
				return Limit{all: true}, nil
			}
			if CheckFolder(p) != nil {
				return Limit{}, bad("folders", "holds an entry that is not a folder name")
			}
			l.prefixes = append(l.prefixes, normalInbox(p))
			continue
		}
		if CheckFolder(e) != nil {
			return Limit{}, bad("folders", "holds an entry that is not a folder name")
		}
		l.exact = append(l.exact, normalInbox(e))
	}
	return l, nil
}

// All reports whether the limit allows every folder.
func (l Limit) All() bool { return l.all }

// Allows reports whether folder lies inside the limit.
func (l Limit) Allows(folder string) bool {
	if l.all {
		return true
	}
	f := normalInbox(folder)
	for _, e := range l.exact {
		if f == e {
			return true
		}
	}
	for _, p := range l.prefixes {
		if strings.HasPrefix(f, p) {
			return true
		}
	}
	return false
}

// normalInbox spells INBOX, in any case, as INBOX, also as the first level of a hierarchy ("inbox/x" is "INBOX/x"),
// since the name INBOX is case-insensitive (RFC 9051 5.1).
func normalInbox(f string) string {
	if len(f) >= 5 && strings.EqualFold(f[:5], "INBOX") && (len(f) == 5 || f[5] == '/' || f[5] == '.') {
		return "INBOX" + f[5:]
	}
	return f
}

// Folders returns the folders a verb's arguments name: the folder it opens and a move's target.
func Folders(a Args) []string {
	var out []string
	if a.Folder != "" {
		out = append(out, a.Folder)
	}
	if a.To != "" {
		out = append(out, a.To)
	}
	return out
}

// Senders parses the sender addresses a connection may send as: config ConfigFrom, else the login when it is an
// address. Addresses compare case-insensitively.
func Senders(config map[string]string) []string {
	raw := config[ConfigFrom]
	if strings.TrimSpace(raw) == "" {
		raw = config[ConfigLogin]
	}
	var out []string
	for e := range strings.SplitSeq(raw, ",") {
		e = strings.TrimSpace(e)
		if CheckAddress(e) == nil {
			out = append(out, strings.ToLower(e))
		}
	}
	return out
}

// SenderAllowed reports whether addr is one of senders (Senders).
func SenderAllowed(senders []string, addr string) bool {
	a := strings.ToLower(addr)
	for _, s := range senders {
		if s == a {
			return true
		}
	}
	return false
}
