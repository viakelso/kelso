// Package trust decides whether the author of a free-text field is trusted (10 Source trust). Trust is per author,
// not per connection: connectors name the author field of each free-text field in their field maps, and the workspace
// says what "trusted" means per connector or connection in the policy document's trust section.
//
// A Matcher is compiled from a Spec once and is safe for concurrent use. An author matches when any of the spec's
// predicates holds:
//
//   - Authors: the author value matches a glob ('*' any run, '?' one character; case-insensitive);
//   - Domains: the author is a mail address (bare, or "Name <addr>") whose domain is a listed domain or a subdomain
//     of one;
//   - Orgs: the connector reports the author as a member of a listed organisation or workspace;
//   - Collaborators: the author may push to the repository (push, maintain or admin), as looked up for that author,
//     on a repository whose owner Orgs lists;
//   - OwnChats: the author is the connection's own account.
//
// What a connector reports is read from the author's siblings in the item (Attrs), and only values that state the
// relation count; every other value, and a missing one, is untrusted:
//
//   - github's author_association, which is a fact about the item's own repository: it counts only when that
//     repository's owner (Author.Owner) is listed in Orgs, an organisation or a user's login. Anyone can own a
//     repository and add collaborators to it, so on any other repository, or one the item doesn't name, every
//     association is untrusted and nothing is looked up. On a listed owner's repository, OWNER (the owner, who
//     administers it) and MEMBER (a member of the owning organisation) satisfy Orgs; with Collaborators, OWNER also
//     satisfies Collaborators, and COLLABORATOR (invited to the repository) and MEMBER satisfy it only with AttrPush
//     "true": the author's permission on the repository, looked up by the gateway (GitHub's collaborator permission,
//     cached) and set only when it is push or higher. A read or triage collaborator and a failed lookup don't count
//     (NeedsPush says when to look up). CONTRIBUTOR, FIRST_TIME_CONTRIBUTOR, FIRST_TIMER, MANNEQUIN and NONE never
//     count, without a lookup. Collaborators without Orgs trusts no repository, so no association.
//   - a slack message's author workspace (AttrTeam) satisfies Orgs when it is a listed workspace.
//
// Connectors that report nothing never satisfy Orgs or Collaborators.
package trust

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
)

// Limits on a spec, checked by Compile.
const (
	MaxEntries  = 256
	MaxEntryLen = 256
)

// Spec is the trust section of one connector or connection (the policy document's TrustSpec).
type Spec struct {
	Domains       []string
	Authors       []string
	Orgs          []string
	Collaborators bool
	OwnChats      bool
}

// Author is the author of one field: its value at the field map's author path and what the connector reports about
// it.
type Author struct {
	// Value is the author field's value (a login, a user id, a mail address); empty when the field has no author
	// path or the item has no author, which is never trusted.
	Value string
	// Attrs are connector-reported facts about the author (AttrAssociation, AttrTeam).
	Attrs map[string]string
	// Account is the connection's own account (the user's login or mailbox) when known.
	Account string
	// Owner is the owner of the container the item belongs to (a repository's owner), when known.
	Owner string
}

// Attribute names in Author.Attrs.
const (
	AttrAssociation = "association" // github author_association
	AttrTeam        = "team"        // slack: the author's workspace (team) id
	AttrPush        = "push"        // "true": the author may push to the repository (looked up, never read from the item)
)

// Matcher is a compiled Spec. The zero value (and nil) trusts nobody.
type Matcher struct {
	authors       []string
	domains       []string
	orgs          []string
	collaborators bool
	ownChats      bool
}

// ErrSpec reports an invalid spec.
var ErrSpec = errors.New("trust: invalid spec")

// Compile validates a spec and compiles it.
func Compile(s Spec) (*Matcher, error) {
	m := &Matcher{collaborators: s.Collaborators, ownChats: s.OwnChats}
	if len(s.Authors)+len(s.Domains)+len(s.Orgs) > MaxEntries {
		return nil, fmt.Errorf("%w: more than %d entries", ErrSpec, MaxEntries)
	}
	for _, a := range s.Authors {
		a = strings.TrimSpace(a)
		if a == "" || len(a) > MaxEntryLen || strings.Trim(a, "*?") == "" {
			return nil, fmt.Errorf("%w: author %q", ErrSpec, clip(a))
		}
		m.authors = append(m.authors, strings.ToLower(a))
	}
	for _, d := range s.Domains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@")))
		d = strings.TrimPrefix(d, "*.")
		if !validDomain(d) {
			return nil, fmt.Errorf("%w: domain %q", ErrSpec, clip(d))
		}
		m.domains = append(m.domains, d)
	}
	for _, o := range s.Orgs {
		o = strings.TrimSpace(o)
		if o == "" || len(o) > MaxEntryLen || strings.ContainsAny(o, "*?") {
			return nil, fmt.Errorf("%w: org %q", ErrSpec, clip(o))
		}
		m.orgs = append(m.orgs, strings.ToLower(o))
	}
	return m, nil
}

// Trusted reports whether a is trusted.
func (m *Matcher) Trusted(a Author) bool {
	if m == nil || strings.TrimSpace(a.Value) == "" {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(a.Value))
	for _, g := range m.authors {
		if Glob(g, v) {
			return true
		}
	}
	if len(m.domains) > 0 {
		if d, ok := mailDomain(a.Value); ok {
			for _, want := range m.domains {
				if d == want || strings.HasSuffix(d, "."+want) {
					return true
				}
			}
		}
	}
	// A repository association is a fact about the item's own repository, which anyone can own: it vouches for the
	// author only on a repository whose owner the spec lists (trustedRepo).
	assoc := strings.ToUpper(strings.TrimSpace(a.Attrs[AttrAssociation]))
	if m.trustedRepo(a) {
		if m.collaborators && (assoc == "OWNER" || (pushCandidate(assoc) && a.Attrs[AttrPush] == "true")) {
			return true
		}
		if assoc == "OWNER" || assoc == "MEMBER" {
			return true // Orgs: the owner or a member of a listed organisation
		}
	}
	if t := a.Attrs[AttrTeam]; t != "" && m.org(t) {
		return true
	}
	if m.ownChats && a.Account != "" && strings.EqualFold(strings.TrimSpace(a.Account), strings.TrimSpace(a.Value)) {
		return true
	}
	return false
}

// NeedsPush reports whether a's trust depends on its permission on the repository: the spec trusts collaborators,
// a is a collaborator or an organisation member of a known repository, and nothing else trusts it. The caller then
// looks the permission up and sets AttrPush when it is push or higher.
func (m *Matcher) NeedsPush(a Author) bool {
	if m == nil || !m.collaborators || !m.trustedRepo(a) || a.Attrs[AttrPush] != "" || strings.TrimSpace(a.Value) == "" {
		return false
	}
	return pushCandidate(strings.ToUpper(strings.TrimSpace(a.Attrs[AttrAssociation]))) && !m.Trusted(a)
}

// trustedRepo reports whether a's item belongs to a repository whose owner the spec lists in Orgs (an organisation
// or a user's login): the only repositories on which a repository association counts. An unknown owner is not.
func (m *Matcher) trustedRepo(a Author) bool { return a.Owner != "" && m.org(a.Owner) }

// pushCandidate is an association whose permission may be push or higher without making the author the owner.
func pushCandidate(assoc string) bool { return assoc == "COLLABORATOR" || assoc == "MEMBER" }

func (m *Matcher) org(o string) bool {
	o = strings.ToLower(o)
	for _, x := range m.orgs {
		if x == o {
			return true
		}
	}
	return false
}

// mailDomain returns the lower-cased domain of a mail address ("a@b.example" or "Name <a@b.example>").
func mailDomain(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "@") || len(s) > 998 {
		return "", false
	}
	addr := s
	if a, err := mail.ParseAddress(s); err == nil {
		addr = a.Address
	} else if strings.ContainsAny(s, " <>\",;") {
		return "", false
	}
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", false
	}
	d := strings.TrimSuffix(strings.ToLower(addr[at+1:]), ".")
	return d, validDomain(d)
}

// validDomain reports a plausible DNS name: labels of letters, digits and hyphens, at least two labels.
func validDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// Glob matches s against a pattern with '*' (any run, possibly empty) and '?' (one rune). It runs in O(len(p) ·
// len(s)) time at worst.
func Glob(p, s string) bool {
	pr, sr := []rune(p), []rune(s)
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(sr) {
		switch {
		case pi < len(pr) && (pr[pi] == '?' || pr[pi] == sr[si]):
			pi++
			si++
		case pi < len(pr) && pr[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "…"
	}
	return s
}
