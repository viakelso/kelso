package manifest

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

func TestCompatAllowed(t *testing.T) {
	prev := load(t, "github")
	if fs := CompatFindings(prev, prev); len(fs) != 0 {
		t.Fatalf("identical: %v", fs)
	}
	allowed := []struct {
		name string
		mut  func(m *Manifest)
	}{
		{"add op", func(m *Manifest) {
			m.Ops = append(m.Ops, Op{ID: "github.pull.get", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "GET", Path: "/repos/{owner}/{repo}/pulls/{number}"}}})
		}},
		{"add op version", func(m *Manifest) {
			o := m.Ops[0]
			o.Version = 2
			o.Routes = []Route{{Method: "GET", Path: "/repos/{owner}/{repo}/issues/{number}/v2"}}
			m.Ops = append(m.Ops, o)
		}},
		{"narrow fence", func(m *Manifest) { m.Fence["default"] = []string{"https://api.github.com/repos/"} }},
		{"add a setting with a default", func(m *Manifest) {
			m.Config = append(m.Config, ConfigField{Name: "max_items", Pattern: "^[1-9][0-9]*$", Default: "100"})
		}},
		{"add an optional setting", func(m *Manifest) { m.Config = append(m.Config, ConfigField{Name: "label_hint", Optional: true}) }},
		{"drop fence slot", func(m *Manifest) { delete(m.Fence, "oauth") }},
		{"add effect", func(m *Manifest) { m.Ops[2].Effects = append(m.Ops[2].Effects, EffectCost) }},
		{"raise risk", func(m *Manifest) { m.Ops[2].Risk = 4 }},
		{"drop route", func(m *Manifest) { m.Ops[0].Routes = m.Ops[0].Routes[:0] }},
		{"fewer scopes", func(m *Manifest) { m.Auth.Variants[0].OAuth.Scopes = []string{"repo"} }},
		{"drop variant", func(m *Manifest) { m.Auth.Variants = m.Auth.Variants[:1] }},
		{"narrow raw prefix", func(m *Manifest) { m.Raw.Prefixes = []string{"/repos/acme/", "/user/repos"} }},
		{"drop raw", func(m *Manifest) { m.Raw = nil }},
		{"drop request header", func(m *Manifest) { m.Headers.Request = m.Headers.Request[:1] }},
		{"set typed_only", func(m *Manifest) { m.Ops[0].TypedOnly = true }},
		{"lower a limit", func(m *Manifest) { m.Limits = &Limits{MaxResponseBytes: 1 << 20} }},
		{"add sensitive root", func(m *Manifest) { m.GraphQL.SensitiveRoots = []string{"viewer"} }},
		{"new version keeps a read_post route", func(m *Manifest) {
			i := slices.IndexFunc(m.Ops, func(o Op) bool { return slices.ContainsFunc(o.Routes, func(r Route) bool { return r.ReadPost }) })
			o := m.Ops[i]
			o.Version++
			m.Ops = append(m.Ops, o)
		}},
		// The label, kind and context describe the pinned account; only the id pointers and the probe define it.
		{"account display", func(m *Manifest) {
			m.Account.Label, m.Account.Context = "/name", "/company"
			m.Account.Kind = &AccountKind{BotWhen: "/type"}
			m.Account.Admin = &AccountAdmin{Pointer: "/roles", Word: "admin"}
		}},
		{"op actors", func(m *Manifest) { m.Ops[0].Actors = []string{ActorPerson} }},
		{"op scopes", func(m *Manifest) { m.Ops[0].Scopes = []string{"repo"} }},
		// A raw request that matches a route with pinned documents is refused (Class.Pinned), so the route
		// reclassifies nothing the raw tier could send.
		{"read_post route with pinned documents", func(m *Manifest) {
			m.Ops = append(m.Ops, Op{ID: "github.pull.closing_issue.list", Version: 1, Kind: KindRead, Risk: 1,
				Routes: []Route{{Method: "POST", Path: "/graphql", ReadPost: true, Documents: []string{"sha256:aa"}}}})
		}},
		{"read_post without raw", func(m *Manifest) {
			m.Raw = nil
			m.Ops = append(m.Ops, Op{ID: "github.code.search", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "POST", Path: "/search/code", ReadPost: true}}})
		}},
	}
	for _, c := range allowed {
		next := load(t, "github")
		c.mut(&next)
		next.Version = "1.5.0"
		if fs := CompatFindings(prev, next); len(fs) != 0 {
			t.Errorf("%s: %v", c.name, fs)
		}
	}
}

func TestCompatRefused(t *testing.T) {
	prev := load(t, "github")
	prev.Limits = &Limits{MaxResponseBytes: 1 << 20}
	prev.Ops[0].TypedOnly = true
	cases := []struct {
		code string
		mut  func(m *Manifest)
	}{
		{"compat_version_bump", func(m *Manifest) { m.Version = "1.4.0"; m.Title = "x" }},
		{"compat_version_bump", func(m *Manifest) { m.Version = "1.3.9" }},
		{"compat_major", func(m *Manifest) { m.Version = "2.0.0" }},
		{"compat_id", func(m *Manifest) { m.ID = "gitlab" }},
		{"compat_fence_widened", func(m *Manifest) { m.Fence["default"] = append(m.Fence["default"], "https://uploads.github.com/") }},
		{"compat_fence_widened", func(m *Manifest) { m.Fence["oauth"] = []string{"https://github.com/login/oauth/"} }},
		{"compat_fence_slot", func(m *Manifest) { m.Fence["upload"] = []string{"https://uploads.github.com/"} }},
		{"compat_config", func(m *Manifest) { m.Config = []ConfigField{{Name: "host"}} }},
		// A new setting a connection must fill in: an existing connection has no value for it.
		{"compat_config", func(m *Manifest) { m.Config = []ConfigField{{Name: "max_items", Pattern: "^[1-9][0-9]*$"}} }},
		{"compat_auth_variant", func(m *Manifest) {
			m.Auth.Variants = append(m.Auth.Variants, AuthVariant{ID: "app", Kind: AuthBearer, Header: &HeaderAuth{Name: "Authorization"}})
		}},
		{"compat_auth_injection", func(m *Manifest) { m.Auth.Variants[1].Header.Scheme = "token" }},
		{"compat_auth_scopes", func(m *Manifest) {
			m.Auth.Variants[0].OAuth.Scopes = append(m.Auth.Variants[0].OAuth.Scopes, "delete_repo")
		}},
		{"compat_auth_oauth", func(m *Manifest) { m.Auth.Variants[0].OAuth.Refresh = true }},
		{"compat_account", func(m *Manifest) { m.Account.ID = Pointers{"/login"} }},
		{"compat_raw_prefix", func(m *Manifest) { m.Raw.Prefixes = append(m.Raw.Prefixes, "/gists/") }},
		{"compat_raw_prefix", func(m *Manifest) { m.Raw.Prefixes = []string{"/use"} }},
		{"compat_graphql_roots", func(m *Manifest) { prev.GraphQL.SensitiveRoots = []string{"viewer"} }},
		{"compat_headers", func(m *Manifest) { m.Headers.Request = append(m.Headers.Request, "X-GitHub-Api-Version") }},
		{"compat_limits", func(m *Manifest) { m.Limits = nil }},
		{"compat_limits", func(m *Manifest) { m.Limits = &Limits{MaxResponseBytes: 2 << 20} }},
		{"compat_limits", func(m *Manifest) { m.Limits = &Limits{MaxResponseBytes: 1 << 20, Decompress: true} }},
		{"compat_op_removed", func(m *Manifest) { m.Ops = m.Ops[1:] }},
		{"compat_op_kind", func(m *Manifest) { m.Ops[0].Kind = KindWrite }},
		{"compat_op_risk", func(m *Manifest) { m.Ops[6].Risk = 3 }},
		{"compat_op_effects", func(m *Manifest) { m.Ops[6].Effects = []string{EffectDestructive} }},
		{"compat_op_flow", func(m *Manifest) { m.Ops[0].Flow = []string{FlowPrivateData} }},
		{"compat_op_answers_with", func(m *Manifest) {
			prev.Ops[2].AnswersWith = &AnswersWith{Op: "github.issue.get", Keep: []string{"id"}}
			m.Ops[2].AnswersWith = &AnswersWith{Op: "github.issue.get", Keep: []string{"id", "url"}}
		}},
		{"compat_op_raw_answers_with", func(m *Manifest) {
			prev.Ops[2].RawAnswersWith = "github.issue.get"
		}},
		{"compat_op_bind", func(m *Manifest) { m.Ops[2].Bind = []string{"owner"} }},
		{"compat_op_resolve", func(m *Manifest) { m.Ops[2].Resolve = []string{"number"} }},
		{"compat_op_route", func(m *Manifest) {
			m.Ops[6].Routes = append(m.Ops[6].Routes, Route{Method: "POST", Path: "/repos/{owner}/{repo}/delete"})
		}},
		{"compat_op_route", func(m *Manifest) { m.Ops[0].Routes[0].Slot = "oauth" }},
		{"compat_op_route", func(m *Manifest) { m.Ops[0].Routes[0].Base = "https://api.github.com/v4/" }},
		{"compat_op_route", func(m *Manifest) { m.Ops[6].Routes[0].DeleteBody = true }},
		{"compat_op_route", func(m *Manifest) { m.Ops[0].Routes[0].RawReads = []string{"github.issue.get"} }},
		{"compat_op_route", func(m *Manifest) { m.Ops[2].Routes[0].Documents = []string{"sha256:0000"} }},
		{"compat_op_idempotency", func(m *Manifest) { m.Ops[2].Idempotency = IdempotencyNatural }},
		{"compat_op_wire", func(m *Manifest) { m.Ops[2].Wire = WireMulti }},
		{"compat_op_typed_only", func(m *Manifest) { m.Ops[0].TypedOnly = false }},
		{"compat_op_cache", func(m *Manifest) { m.Ops[1].CacheTTL = 60 }},
		{"compat_partitions", func(m *Manifest) { m.Partitions = nil }},
		{"compat_webhooks", func(m *Manifest) { m.Webhooks = nil }},
		{"compat_stream", func(m *Manifest) { m.Streams = []Stream{{Kind: "events"}} }},
		// A new read_post route turns raw POSTs from write into read.
		{"compat_read_post", func(m *Manifest) {
			m.Ops = append(m.Ops, Op{ID: "github.code.search", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "POST", Path: "/search/code", ReadPost: true}}})
		}},
	}
	for _, c := range cases {
		saved := prev.GraphQL.SensitiveRoots
		next := load(t, "github")
		next.Limits = &Limits{MaxResponseBytes: 1 << 20}
		next.Ops[0].TypedOnly = true
		next.Version = "1.5.0"
		c.mut(&next)
		got := codes(CompatFindings(prev, next))
		if !slices.Contains(got, c.code) {
			t.Errorf("%s: findings %v", c.code, got)
		}
		prev.GraphQL.SensitiveRoots = saved
	}
	next := load(t, "github")
	next.Version = "1.5.0"
	next.Ops = next.Ops[1:]
	if err := CheckCompat(load(t, "github"), next); !errors.Is(err, ErrLint) {
		t.Errorf("CheckCompat: %v", err)
	}
}

// The pinned GraphQL documents of a route are a set: their order is no change and dropping some (a non-empty subset
// left) narrows the route, while a new one, or dropping every pin (any document), widens it.
func TestCompatRouteDocuments(t *testing.T) {
	with := func(docs ...string) Manifest {
		m := load(t, "github")
		m.Ops[2].Routes[0].Documents = docs
		return m
	}
	prev := with("sha256:aa", "sha256:bb")
	next := with("sha256:bb", "sha256:aa")
	next.Version = "1.5.0"
	if fs := CompatFindings(prev, next); slices.Contains(codes(fs), "compat_op_route") {
		t.Errorf("reordered documents: %v", fs)
	}
	for _, docs := range [][]string{{"sha256:aa"}, {"sha256:bb"}} {
		next := with(docs...)
		next.Version = "1.5.0"
		if fs := CompatFindings(prev, next); len(fs) != 0 {
			t.Errorf("narrowed documents %v: %v", docs, fs)
		}
	}
	// A narrowing doesn't excuse another change of the same route.
	moved := with("sha256:aa")
	moved.Version = "1.5.0"
	moved.Ops[2].Routes[0].Path += "/x"
	if got := codes(CompatFindings(prev, moved)); !slices.Contains(got, "compat_op_route") {
		t.Errorf("narrowed and moved: findings %v", got)
	}
	for _, docs := range [][]string{nil, {"sha256:aa", "sha256:bb", "sha256:cc"}, {"sha256:aa", "sha256:cc"}, {"sha256:cc"}} {
		next := with(docs...)
		next.Version = "1.5.0"
		if got := codes(CompatFindings(prev, next)); !slices.Contains(got, "compat_op_route") {
			t.Errorf("documents %v: findings %v", docs, got)
		}
	}
}

// A change of per_server makes two accounts of one, or one of two. Saying it for the first time is no change.
func TestCompatPerServer(t *testing.T) {
	on, pinned := true, func(f Finding) bool { return f.Code == "compat_account" }
	prev, next := load(t, "jira"), load(t, "jira")
	next.Account.PerServer = &on
	if fs := CompatFindings(prev, next); !slices.ContainsFunc(fs, pinned) {
		t.Errorf("changed: %v", fs)
	}
	prev.Account.PerServer = nil
	if fs := CompatFindings(prev, next); slices.ContainsFunc(fs, pinned) {
		t.Errorf("said for the first time: %v", fs)
	}
}

// The first default entry names the server the pinned accounts belong to (AccountHost, the broker's account index). A
// connector update keeps the pin, so it can't put another server there.
func TestCompatAccountServer(t *testing.T) {
	prev, next := load(t, "jira"), load(t, "jira")
	first := prev.Fence["default"][0]
	const other = "https://files.example.org/"
	prev.Fence["default"], next.Fence["default"] = []string{first, other}, []string{other, first}
	moved := func(f Finding) bool { return f.Code == "compat_account" }
	if fs := CompatFindings(prev, next); !slices.ContainsFunc(fs, moved) {
		t.Errorf("another server first: %v", fs)
	}
	next.Fence["default"] = []string{first + "sub/", other}
	if fs := CompatFindings(prev, next); slices.ContainsFunc(fs, moved) {
		t.Errorf("a narrower path on the same server: %v", fs)
	}
}

// A better account id may come within a major: pins made with the old one move to it. Once there, it stays.
func TestCompatStableID(t *testing.T) {
	pinned := func(f Finding) bool { return f.Code == "compat_account" }
	prev, next := load(t, "github"), load(t, "github")
	next.Account.StableID, next.Account.ActsAs = Pointers{"/node_id"}, "/login"
	if fs := CompatFindings(prev, next); slices.ContainsFunc(fs, pinned) {
		t.Errorf("added: %v", fs)
	}
	for name, change := range map[string]func(a *Account){
		"dropped": func(a *Account) { a.StableID, a.ActsAs = nil, "" },
		"another": func(a *Account) { a.StableID = Pointers{"/id"} },
		"acts_as": func(a *Account) { a.ActsAs = "/name" },
	} {
		after := load(t, "github")
		after.Account.StableID, after.Account.ActsAs = Pointers{"/node_id"}, "/login"
		change(after.Account)
		if fs := CompatFindings(next, after); !slices.ContainsFunc(fs, pinned) {
			t.Errorf("%s: %v", name, fs)
		}
	}
}

// Google's narrow sign-ins were identified by userinfo already; now every sign-in is, with a stable id beside the address.
// Without the stable id, or by another request, the pins would name something else.
func TestCompatAlternativeProbeBecomesTheOnlyOne(t *testing.T) {
	account := func(stable Pointers, path string) *Account {
		return &Account{Probe: Probe{Method: "GET", URL: path}, OK: &Predicate{Pointer: "/email_verified", Equals: json.RawMessage("true")},
			ID: Pointers{"/email"}, StableID: stable, ActsAs: "/email", Lower: true}
	}
	const userinfo = "https://openidconnect.googleapis.com/v1/userinfo"
	prev := load(t, "github")
	alt := account(nil, userinfo)
	prev.Account = &Account{Probe: Probe{Method: "GET", Path: "/users/me/profile"}, ID: Pointers{"/emailAddress"}, Lower: true,
		Alt: &AltProbe{Probe: alt.Probe, OK: alt.OK, ID: alt.ID, WhenScopesLack: []string{"mail"}}}
	for name, tc := range map[string]struct {
		next *Account
		ok   bool
	}{
		"with a stable id": {account(Pointers{"/sub"}, userinfo), true},
		"without":          {account(nil, userinfo), false},
		"another request":  {account(Pointers{"/sub"}, "https://openidconnect.googleapis.com/v2/userinfo"), false},
	} {
		next := load(t, "github")
		next.Account = tc.next
		if bad := slices.ContainsFunc(CompatFindings(prev, next), func(f Finding) bool { return f.Code == "compat_account" }); bad == tc.ok {
			t.Errorf("%s: refused %v", name, bad)
		}
	}
}

// TestCompatCoversWhen: a later minor may cover an op for more calls, never for fewer: a rule on it would stop holding.
func TestCompatCoversWhen(t *testing.T) {
	with := func(covers []string, when ...CoversWhen) Manifest {
		m := load(t, "github")
		m.Ops[2].Covers, m.Ops[2].CoversWhen = covers, when
		return m
	}
	c := CoversWhen{Op: "github.issue.get", Input: "state", Not: []string{"open"}}
	for name, x := range map[string]struct {
		next Manifest
		ok   bool
	}{
		"for every call":     {with([]string{c.Op}), true},
		"fewer values out":   {with(nil, CoversWhen{Op: c.Op, Input: c.Input}), true},
		"one more condition": {with(nil, c, CoversWhen{Op: c.Op, Input: "body"}), true},
		"gone":               {with(nil), false},
		"another field":      {with(nil, CoversWhen{Op: c.Op, Input: "body", Not: c.Not}), false},
		"more values out":    {with(nil, CoversWhen{Op: c.Op, Input: c.Input, Not: []string{"open", "x"}}), false},
	} {
		x.next.Version = "1.5.0"
		if got := codes(CompatFindings(with(nil, c), x.next)); slices.Contains(got, "compat_op_covers") == x.ok {
			t.Errorf("%s: findings %v", name, got)
		}
	}
}
