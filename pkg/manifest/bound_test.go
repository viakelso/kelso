package manifest

import (
	"errors"
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// A Slack- and Gmail-shaped manifest: route paths relative to a base with a path, an exact entry next to it.
func baseManifest() Manifest {
	return Manifest{
		ID: "chat", Version: "1.0.0", Contract: 1,
		Auth:    Auth{Variants: []AuthVariant{{ID: "token", Kind: AuthBearer, Header: &HeaderAuth{Name: "Authorization", Scheme: "Bearer"}}}},
		Account: &Account{Probe: Probe{Method: "POST", Path: "/auth.test"}, ID: Pointers{"/team_id", "/user_id"}, Steady: SteadyAlways},
		Fence: map[string][]string{
			"default": {"https://chat.example/api/", "https://id.example/v1/userinfo"},
			"oauth":   {"https://auth.example/token"},
		},
		Raw: &Raw{Base: "https://chat.example/api", Prefixes: []string{"/conversations."}},
		Ops: []Op{
			{ID: "chat.channel.list", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "GET", Path: "/conversations.list"}}},
			{ID: "chat.message.post", Version: 1, Kind: KindWrite, Risk: 2, Effects: []string{EffectOutward}, Idempotency: IdempotencyAtMostOnce,
				Routes: []Route{{Method: "POST", Path: "/chat.postMessage"}}},
		},
	}
}

func bind(t *testing.T, m Manifest) *Bound {
	t.Helper()
	if fs := Lint(m); len(fs) > 0 {
		t.Fatalf("lint: %v", fs)
	}
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Bind(nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustURL(t *testing.T, s string) netguard.Target {
	t.Helper()
	tg, err := netguard.ParseURL(s)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestBoundRelativeRoutes(t *testing.T) {
	b := bind(t, baseManifest())
	u, err := b.URL("default", "/chat.postMessage", "")
	if err != nil || u.String() != "https://chat.example/api/chat.postMessage" {
		t.Fatalf("URL = %s, %v", u, err)
	}
	if _, err := b.MatchOp("chat.message.post@1", "POST", u); err != nil {
		t.Errorf("MatchOp: %v", err)
	}
	for _, bad := range []string{
		"https://chat.example/chat.postMessage",          // not under the base
		"https://chat.example/api/x/chat.postMessage",    // extra segment
		"https://chat.example:8443/api/chat.postMessage", // other origin
		"https://evil.example/api/chat.postMessage",
	} {
		if _, err := b.MatchOp("chat.message.post@1", "POST", mustURL(t, bad)); err == nil {
			t.Errorf("MatchOp accepted %s", bad)
		}
	}
	if _, err := b.URL("oauth", "/x", ""); !errors.Is(err, ErrOutsideBase) {
		t.Errorf("an exact entry is no base: %v", err)
	}
	p, err := b.ProbeURL(Probe{Method: "POST", Path: "/auth.test"})
	if err != nil || p.String() != "https://chat.example/api/auth.test" {
		t.Errorf("probe path: %s %v", p, err)
	}
	if p, err := b.ProbeURL(Probe{Method: "GET", URL: "https://id.example/v1/userinfo"}); err != nil || p.Host != "id.example" {
		t.Errorf("probe url: %v", err)
	}
	if _, err := b.ProbeURL(Probe{Method: "GET", URL: "https://id.example/v1/userinfo/x"}); err == nil {
		t.Error("probe url outside the fence accepted")
	}
	c, err := b.Classify("GET", mustURL(t, "https://chat.example/api/conversations.list?limit=10"))
	if err != nil || !c.Known || c.Kind != KindRead || c.Ops[0] != "chat.channel.list@1" {
		t.Errorf("Classify: %+v %v", c, err)
	}
	if _, err := b.Classify("POST", mustURL(t, "https://chat.example/api/chat.postMessage")); !errors.Is(err, ErrOutsideRaw) {
		t.Errorf("outside the raw prefixes: %v", err)
	}
	if _, err := b.Classify("GET", mustURL(t, "https://chat.example/conversations.list")); !errors.Is(err, ErrOutsideRaw) {
		t.Errorf("outside the raw base: %v", err)
	}
}

func TestBoundConfigRawBase(t *testing.T) {
	m := load(t, "jira")
	cfg := map[string]string{"host": "jira.acme.example", "cloud": "cloud-7"}
	r, _ := NewRouter(m)
	if _, err := r.Bind(nil); !errors.Is(err, ErrFence) {
		t.Errorf("bind without its config: %v", err)
	}
	b, err := r.Bind(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Both bases of the default slot hold the route.
	for _, u := range []string{"https://jira.acme.example/rest/api/3/issue/ABC-1", "https://api.atlassian.com/ex/jira/cloud-7/rest/api/3/issue/ABC-1"} {
		if _, err := b.MatchOp("jira.issue.get@1", "GET", mustURL(t, u)); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	if _, err := b.MatchOp("jira.issue.get@1", "GET", mustURL(t, "https://api.atlassian.com/ex/jira/cloud-8/rest/api/3/issue/ABC-1")); err == nil {
		t.Error("another cloud id matched")
	}
	if c, err := b.Classify("POST", mustURL(t, "https://jira.acme.example/rest/api/3/search/jql")); err != nil || c.Kind != KindRead {
		t.Errorf("read POST: %+v %v", c, err)
	}
}

// Narrowing the record's fence restricts which URLs pass step 10; it never moves route bases, params, the
// URLs Bound builds or the identity probe.
func TestBoundNarrowedRecordFence(t *testing.T) {
	m := load(t, "github")
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Bind(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The design's canonical narrowing: default https://api.github.com/ -> https://api.github.com/repos/acme/.
	derived, _ := ResolveFence(m, nil)
	narrowed := map[string][]brokerlocal.FenceEntry{
		"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/repos/acme/"}},
		"oauth":   derived["oauth"],
	}

	legit := mustURL(t, "https://api.github.com/repos/acme/widget/issues/1")
	mt, err := b.MatchOp("github.issue.get@1", "GET", legit)
	if err != nil || mt.Params["owner"] != "acme" || mt.Params["repo"] != "widget" {
		t.Fatalf("legitimate URL after narrowing: %+v %v", mt, err)
	}
	if !brokerlocal.InFence(narrowed["default"], legit) {
		t.Fatal("legitimate URL must pass the narrowed fence")
	}
	shifted := mustURL(t, "https://api.github.com/repos/acme/repos/x/y/issues/1")
	if _, err := b.MatchOp("github.issue.get@1", "GET", shifted); err == nil {
		t.Fatal("a URL shifted under the narrowed prefix matched a route")
	}
	other := mustURL(t, "https://api.github.com/repos/evil/widget/issues/1")
	if _, err := b.MatchOp("github.issue.get@1", "GET", other); err != nil {
		t.Fatalf("step 8 is independent of narrowing: %v", err)
	}
	if brokerlocal.InFence(narrowed["default"], other) {
		t.Fatal("step 10 must refuse a URL outside the narrowed fence")
	}
	p, err := b.ProbeURL(m.Account.Probe)
	if err != nil || p.String() != "https://api.github.com/user" {
		t.Fatalf("probe URL moved: %s %v", p, err)
	}
	u, err := b.URL("default", "/repos/acme/widget/issues/1", "")
	if err != nil || u != legit {
		t.Fatalf("URL moved: %s %v", u, err)
	}
}

func TestRawURL(t *testing.T) {
	r, err := NewRouter(load(t, "github"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Bind(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := b.RawURL("/repos/acme/web/issues", "state=open")
	if err != nil || u.String() != "https://api.github.com/repos/acme/web/issues?state=open" {
		t.Fatalf("%v %v", u, err)
	}
	if c, err := b.Classify("GET", u); err != nil || c.By != ByOp {
		t.Fatalf("round trip: %+v %v", c, err)
	}
	for _, bad := range []string{"/users/x", "/repos/../x", "repos/x"} {
		if _, err := b.RawURL(bad, ""); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
