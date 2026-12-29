package manifest

import (
	"errors"
	"slices"
	"testing"
)

// twoHostRaw is twoRootManifest with a raw tier over both hosts: the mail host's root with /mail/v1/, and the www
// host's root with /calendar/v3/ (a fence entry of its own) and /drive/v3/.
func twoHostRaw() Manifest {
	m := twoRootManifest()
	m.Fence["default"] = append(m.Fence["default"], "https://www.example/drive/v3/")
	m.Ops = append(m.Ops,
		Op{ID: "chat.event.delete", Version: 1, Kind: KindWrite, Risk: 3, Effects: []string{EffectDestructive},
			Idempotency: IdempotencyAtMostOnce,
			Routes:      []Route{{Method: "DELETE", Path: "/calendars/{calendar}/events/{event}", Base: "https://www.example/calendar/v3/"}}},
		Op{ID: "chat.message.send", Version: 1, Kind: KindWrite, Risk: 3, Effects: []string{EffectOutward},
			Idempotency: IdempotencyAtMostOnce, Routes: []Route{{Method: "POST", Path: "/users/me/messages/send"}}},
	)
	m.Raw = &Raw{
		Base: "https://mail.example", Prefixes: []string{"/mail/v1/users/me/messages", "/mail/v1/users/me/labels"},
		Bases: []RawBase{{Base: "https://www.example", Prefixes: []string{"/calendar/v3/", "/drive/v3/"}}},
	}
	m.Patterns = []Pattern{{ID: "chat.drive.export", Match: PatternMatch{HTTP: &HTTPMatch{Methods: []string{"POST"},
		Path: "/drive/v3/files/*/export"}}, As: ParsePatternClass(CategoryRead)}}
	return m
}

func TestRawBasesClassify(t *testing.T) {
	m := twoHostRaw()
	b := bind(t, m)
	r, _ := NewRouter(m)
	cases := []struct {
		method, url, path string
		by, kind, op      string
	}{
		// Op routes match by their template below the request's raw base.
		{"GET", "https://mail.example/mail/v1/users/me/messages", "/mail/v1/users/me/messages", ByOp, KindRead, "chat.message.list@1"},
		{"POST", "https://mail.example/mail/v1/users/me/messages/send", "/mail/v1/users/me/messages/send", ByOp, KindWrite, "chat.message.send@1"},
		{"GET", "https://www.example/calendar/v3/calendars/primary/events", "/calendar/v3/calendars/primary/events", ByOp, KindRead, "chat.event.list@1"},
		{"DELETE", "https://www.example/calendar/v3/calendars/p/events/e1", "/calendar/v3/calendars/p/events/e1", ByOp, KindWrite, "chat.event.delete@1"},
		// Patterns and defaults on the second base.
		{"POST", "https://www.example/drive/v3/files/f1/export", "/drive/v3/files/f1/export", ByPattern, KindRead, "chat.drive.export"},
		{"GET", "https://www.example/drive/v3/files", "/drive/v3/files", ByDefault, KindRead, ""},
		{"POST", "https://www.example/drive/v3/files", "/drive/v3/files", ByDefault, KindWrite, ""},
	}
	for _, c := range cases {
		got, err := b.Classify(c.method, mustURL(t, c.url))
		if err != nil || got.By != c.by || got.Kind != c.kind || c.op != "" && (len(got.Ops) == 0 || got.Ops[0] != c.op) {
			t.Errorf("Bound.Classify(%s %s) = %+v, %v", c.method, c.url, got, err)
		}
		rc, err := r.Classify(c.method, c.path)
		if err != nil || rc.By != got.By || rc.Kind != got.Kind || !slices.Equal(rc.Ops, got.Ops) {
			t.Errorf("Router.Classify(%s %s) = %+v, %v; the bound gave %+v", c.method, c.path, rc, err, got)
		}
		u, err := b.RawURL(c.path, "")
		if err != nil || u.String() != c.url {
			t.Errorf("RawURL(%s) = %s, %v", c.path, u, err)
		}
		if rel, ok := b.RawPath(mustURL(t, c.url)); !ok || rel != c.path {
			t.Errorf("RawPath(%s) = %q, %v", c.url, rel, ok)
		}
	}
}

func TestRawBasesRefuse(t *testing.T) {
	b := bind(t, twoHostRaw())
	for _, u := range []string{
		"https://mail.example/calendar/v3/calendars/p/events", // a prefix of the other base, on this host
		"https://www.example/mail/v1/users/me/messages",       // and the other way round
		"https://mail.example/mail/v1/users/me/settings",      // under no prefix
		"https://www.example/calendar/v4/x",                   // under the base, no prefix
		"https://id.example/v1/userinfo",                      // a fence entry no raw base holds
	} {
		if _, err := b.Classify("GET", mustURL(t, u)); !errors.Is(err, ErrOutsideRaw) {
			t.Errorf("Classify(%s) = %v, want ErrOutsideRaw", u, err)
		}
	}
	if _, err := b.RawURL("/mail/v1/users/me/settings", ""); !errors.Is(err, ErrOutsideRaw) {
		t.Errorf("RawURL outside the prefixes: %v", err)
	}
	// Routes no longer match typed calls under an entry the raw tier added: the slot counts as based.
	if _, err := b.MatchOp("chat.message.list@1", "GET", mustURL(t, "https://www.example/drive/v3/users/me/messages")); err == nil {
		t.Error("a route matched under the raw tier's own fence entry")
	}
}

func TestRawBasesGraphQLBase(t *testing.T) {
	m := baseManifest()
	m.Fence["default"] = []string{"https://git.example/api/v4/", "https://git.example/api/graphql"}
	m.Raw = &Raw{Base: "https://git.example/api/v4", Prefixes: []string{"/projects/"}}
	m.Ops = []Op{{ID: "chat.project.get", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "GET", Path: "/projects/{id}"}}}}
	m.Account.Probe = Probe{Method: "GET", Path: "/user"}
	m.GraphQL = &GraphQL{Path: "/graphql", Base: "https://git.example/api", SensitiveRoots: []string{}}
	b := bind(t, m)
	u, err := b.GraphQLURL()
	if err != nil || u.String() != "https://git.example/api/graphql" {
		t.Fatalf("graphql url = %s, %v", u, err)
	}
	// Without a base the path is relative to the first prefix entry, as before.
	m2 := m
	m2.GraphQL = &GraphQL{Path: "/graphql", SensitiveRoots: []string{}}
	m2.Fence = map[string][]string{"default": {"https://git.example/api/v4/"}, "oauth": m.Fence["oauth"]}
	if u, err := bind(t, m2).GraphQLURL(); err != nil || u.String() != "https://git.example/api/v4/graphql" {
		t.Errorf("graphql url without a base = %s, %v", u, err)
	}
	// A raw path that is the GraphQL URL relative to a raw base is refused there.
	m3 := m
	m3.Raw = &Raw{Base: "https://git.example/api", Prefixes: []string{"/v4/projects/", "/graphql"}}
	m3.Fence = map[string][]string{"default": {"https://git.example/api/"}, "oauth": m.Fence["oauth"]}
	r3, _ := NewRouter(m3)
	if _, err := r3.Classify("POST", "/graphql"); !errors.Is(err, ErrGraphQLPath) {
		t.Errorf("raw request to the GraphQL url: %v", err)
	}
	m.GraphQL.Base = "https://git.example/other"
	if got := codes(Lint(m)); !slices.Contains(got, "graphql_base") {
		t.Errorf("lint of a GraphQL base outside the fence: %v", got)
	}
}

func TestRawBasesLint(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Manifest)
		code string
	}{
		{"prefix outside the fence", func(m *Manifest) { m.Raw.Bases[0].Prefixes = append(m.Raw.Bases[0].Prefixes, "/photos/v1/") }, "raw_base_not_a_base"},
		{"prefix without its entry's slash", func(m *Manifest) { m.Raw.Bases[0].Prefixes = []string{"/calendar/v3"} }, "raw_base_not_a_base"},
		{"overlapping relative prefixes", func(m *Manifest) {
			m.Raw.Bases[0].Prefixes = append(m.Raw.Bases[0].Prefixes, "/mail/v1/")
			m.Fence["default"] = append(m.Fence["default"], "https://www.example/mail/v1/")
		}, "raw_prefix_overlap"},
		{"overlapping URLs", func(m *Manifest) {
			m.Raw.Bases = append(m.Raw.Bases, RawBase{Base: "https://www.example/calendar", Prefixes: []string{"/v3/calendars/"}})
		}, "raw_prefix_overlap"},
		{"plain http base", func(m *Manifest) { m.Raw.Bases[0].Base = "http://www.example" }, "raw_base_not_a_base"},
		{"no prefixes", func(m *Manifest) { m.Raw.Bases[0].Prefixes = nil }, "raw_prefixes_missing"},
	}
	if fs := Lint(twoHostRaw()); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
	for _, c := range cases {
		m := twoHostRaw()
		c.edit(&m)
		if got := codes(Lint(m)); !slices.Contains(got, c.code) {
			t.Errorf("%s: lint %v, want %s", c.name, got, c.code)
		}
	}
}

func TestRawBasesCompat(t *testing.T) {
	prev := twoRootManifest()
	next := twoHostRaw()
	next.Version = "1.1.0"
	next.Fence = prev.Fence // fence changes have their own findings
	next.Raw.Bases[0].Prefixes = []string{"/calendar/v3/"}
	if got := codes(CompatFindings(prev, next)); slices.ContainsFunc(got, func(c string) bool { return c == "compat_raw_base" || c == "compat_raw_prefix" }) {
		t.Errorf("adding a raw tier: %v", got)
	}
	prev = next
	next = twoHostRaw()
	next.Version = "1.2.0"
	next.Fence = prev.Fence
	if got := codes(CompatFindings(prev, next)); !slices.Contains(got, "compat_raw_prefix") {
		t.Errorf("a new prefix of an existing base: %v", got)
	}
	next.Raw.Bases = append(next.Raw.Bases, RawBase{Base: "https://other.example", Prefixes: []string{"/x/"}})
	if got := codes(CompatFindings(prev, next)); !slices.Contains(got, "compat_raw_base") {
		t.Errorf("a new base: %v", got)
	}
}
