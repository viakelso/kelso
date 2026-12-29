package trust

import (
	"errors"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func mustCompile(t *testing.T, s Spec) *Matcher {
	t.Helper()
	m, err := Compile(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestTrusted(t *testing.T) {
	m := mustCompile(t, Spec{
		Domains:       []string{"corp.example", "@partner.example"},
		Authors:       []string{"alice", "bot-*"},
		Orgs:          []string{"acme", "T0123"},
		Collaborators: true,
		OwnChats:      true,
	})
	for _, c := range []struct {
		name string
		a    Author
		want bool
	}{
		{"empty author", Author{}, false},
		{"listed author", Author{Value: "Alice"}, true},
		{"author glob", Author{Value: "bot-deploy"}, true},
		{"unknown author", Author{Value: "mallory"}, false},
		{"own domain", Author{Value: "bob@corp.example"}, true},
		{"subdomain", Author{Value: "Bob <bob@mail.corp.example>"}, true},
		{"second domain", Author{Value: "x@partner.example"}, true},
		{"look-alike domain", Author{Value: "bob@corp.example.evil.test"}, false},
		{"suffix without dot", Author{Value: "bob@evilcorp.example"}, false},
		{"collaborator, permission unknown", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "COLLABORATOR"}}, false},
		{"collaborator with push", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "COLLABORATOR", AttrPush: "true"}, Owner: "acme"}, true},
		{"org member with push", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "MEMBER", AttrPush: "true"}, Owner: "acme"}, true},
		{"contributor claiming push", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "CONTRIBUTOR", AttrPush: "true"}, Owner: "acme"}, false},
		{"repository owner", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "owner"}, Owner: "acme"}, true},
		{"org member of an unlisted owner", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "MEMBER"}, Owner: "other"}, false},
		{"first-time contributor", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "FIRST_TIME_CONTRIBUTOR"}}, false},
		{"mannequin", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "MANNEQUIN"}}, false},
		{"unknown association", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "ADMIN"}}, false},
		{"contributor", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "CONTRIBUTOR"}}, false},
		{"none association", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "NONE"}}, false},
		{"own account", Author{Value: "me", Account: "ME"}, true},
		{"slack workspace", Author{Value: "U1", Attrs: map[string]string{AttrTeam: "t0123"}}, true},
		{"slack guest workspace", Author{Value: "U1", Attrs: map[string]string{AttrTeam: "T999"}}, false},
	} {
		if got := m.Trusted(c.a); got != c.want {
			t.Errorf("%s: Trusted(%+v) = %v, want %v", c.name, c.a, got, c.want)
		}
	}
}

// The permission is looked up only where it decides: a collaborator or member of a known repository that nothing
// else trusts, under a spec that trusts collaborators.
func TestNeedsPush(t *testing.T) {
	m := mustCompile(t, Spec{Collaborators: true, Authors: []string{"alice"}, Orgs: []string{"acme"}})
	assoc := func(s string) map[string]string { return map[string]string{AttrAssociation: s} }
	for _, c := range []struct {
		name string
		a    Author
		want bool
	}{
		{"collaborator", Author{Value: "carol", Attrs: assoc("COLLABORATOR"), Owner: "acme"}, true},
		{"member", Author{Value: "carol", Attrs: assoc("member"), Owner: "acme"}, false}, // a listed org's member is trusted already
		{"collaborator of an unlisted owner", Author{Value: "carol", Attrs: assoc("COLLABORATOR"), Owner: "mallory"}, false},
		{"owner", Author{Value: "carol", Attrs: assoc("OWNER"), Owner: "acme"}, false},
		{"contributor", Author{Value: "carol", Attrs: assoc("CONTRIBUTOR"), Owner: "acme"}, false},
		{"trusted by name", Author{Value: "alice", Attrs: assoc("COLLABORATOR"), Owner: "acme"}, false},
		{"no repository", Author{Value: "carol", Attrs: assoc("COLLABORATOR")}, false},
		{"looked up already", Author{Value: "carol", Attrs: map[string]string{AttrAssociation: "COLLABORATOR", AttrPush: "false"}, Owner: "acme"}, false},
	} {
		if got := m.NeedsPush(c.a); got != c.want {
			t.Errorf("%s: NeedsPush = %v, want %v", c.name, got, c.want)
		}
	}
	if mustCompile(t, Spec{Authors: []string{"x"}}).NeedsPush(Author{Value: "carol", Attrs: assoc("COLLABORATOR"), Owner: "acme"}) {
		t.Error("looked up without collaborators in the spec")
	}
}

func TestOrgsNeedTheOwner(t *testing.T) {
	m := mustCompile(t, Spec{Orgs: []string{"acme"}})
	member := map[string]string{AttrAssociation: "MEMBER"}
	if !m.Trusted(Author{Value: "dave", Attrs: member, Owner: "Acme"}) {
		t.Error("member of the listed org not trusted")
	}
	if m.Trusted(Author{Value: "dave", Attrs: member, Owner: "other"}) {
		t.Error("member of another org trusted")
	}
	if m.Trusted(Author{Value: "dave", Attrs: map[string]string{AttrAssociation: "COLLABORATOR"}, Owner: "acme"}) {
		t.Error("collaborator trusted as an org member")
	}
}

func TestNilAndZeroTrustNobody(t *testing.T) {
	var m *Matcher
	if m.Trusted(Author{Value: "x"}) || (&Matcher{}).Trusted(Author{Value: "x", Account: "x"}) {
		t.Fatal("empty matcher trusts")
	}
}

func TestCompileRejects(t *testing.T) {
	for _, s := range []Spec{
		{Authors: []string{""}},
		{Authors: []string{"*"}},
		{Authors: []string{strings.Repeat("a", MaxEntryLen+1)}},
		{Domains: []string{"localhost"}},
		{Domains: []string{"bad_domain.example"}},
		{Domains: []string{"*"}},
		{Orgs: []string{"a*"}},
		{Orgs: make([]string, MaxEntries+1)},
	} {
		if _, err := Compile(s); !errors.Is(err, ErrSpec) {
			t.Errorf("Compile(%+v) = %v, want ErrSpec", s, err)
		}
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"a*", "abc", true}, {"*c", "abc", true}, {"a?c", "abc", true}, {"a?c", "ac", false},
		{"*", "", true}, {"", "", true}, {"", "a", false}, {"a*b*c", "aXbYc", true}, {"a*b*c", "aXbY", false},
		{"ж?к", "жук", true},
	} {
		if got := Glob(c.p, c.s); got != c.want {
			t.Errorf("Glob(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

// TestWideningNeverUntrusts: adding entries to a spec never makes a trusted author untrusted (adding is the
// widening the policy classifies; its opposite must hold too).
func TestWideningNeverUntrusts(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		word := rapid.StringMatching(`[a-z]{1,6}`)
		base := Spec{Authors: rapid.SliceOfN(word, 0, 3).Draw(t, "authors")}
		wider := base
		wider.Authors = append(append([]string(nil), base.Authors...), rapid.SliceOfN(word, 1, 3).Draw(t, "more")...)
		wider.Collaborators = true
		a := Author{Value: word.Draw(t, "author"), Attrs: map[string]string{AttrAssociation: "MEMBER"}}
		m1, err1 := Compile(base)
		m2, err2 := Compile(wider)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		if m1.Trusted(a) && !m2.Trusted(a) {
			t.Fatal("widening untrusted an author")
		}
	})
}

func FuzzTrusted(f *testing.F) {
	m, _ := Compile(Spec{Domains: []string{"corp.example"}, Authors: []string{"a*b"}, Orgs: []string{"acme"}})
	for _, s := range []string{"", "a@corp.example", "\"x\" <a@corp.example>", "<@>", "a@b@corp.example", "aXb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = m.Trusted(Author{Value: s, Attrs: map[string]string{AttrTeam: s}, Owner: s, Account: s})
		_ = Glob(s, s)
	})
}

// TestRepositoryAssociationNeedsATrustedOwner (10 Source trust): author_association is a fact about the item's own
// repository, and anyone can own a repository and add collaborators to it. So an association vouches for an author
// only on a repository whose owner the trust section lists (orgs: an organisation or a user's login); on any other
// repository, or one the item doesn't name, OWNER, COLLABORATOR and MEMBER are untrusted, push or not, and no
// lookup is made.
func TestRepositoryAssociationNeedsATrustedOwner(t *testing.T) {
	m := mustCompile(t, Spec{Collaborators: true, Orgs: []string{"acme", "alice"}})
	a := func(assoc, push, owner string) Author {
		attrs := map[string]string{AttrAssociation: assoc}
		if push != "" {
			attrs[AttrPush] = push
		}
		return Author{Value: "mallory", Attrs: attrs, Owner: owner}
	}
	for _, c := range []struct {
		name string
		a    Author
		want bool
	}{
		{"owner of their own repository", a("OWNER", "", "mallory"), false},
		{"owner, repository unknown", a("OWNER", "", ""), false},
		{"collaborator with push on an unlisted repository", a("COLLABORATOR", "true", "mallory"), false},
		{"member with push of an unlisted org", a("MEMBER", "true", "evil-org"), false},
		{"owner of a listed org's repository", a("OWNER", "", "ACME"), true},
		{"owner of a listed user's repository", a("OWNER", "", "alice"), true},
		{"collaborator with push on a listed user's repository", a("COLLABORATOR", "true", "alice"), true},
		{"collaborator without push on a listed repository", a("COLLABORATOR", "false", "acme"), false},
	} {
		if got := m.Trusted(c.a); got != c.want {
			t.Errorf("%s: Trusted = %v, want %v", c.name, got, c.want)
		}
	}
	if m.NeedsPush(a("COLLABORATOR", "", "mallory")) || !m.NeedsPush(a("COLLABORATOR", "", "alice")) {
		t.Error("a lookup for an unlisted repository, or none for a listed one")
	}
	// collaborators without orgs: no repository is trusted, so no association counts and nothing is looked up.
	bare := mustCompile(t, Spec{Collaborators: true})
	if bare.Trusted(a("OWNER", "", "acme")) || bare.Trusted(a("COLLABORATOR", "true", "acme")) || bare.NeedsPush(a("COLLABORATOR", "", "acme")) {
		t.Error("collaborators without orgs trusts an association")
	}
}
