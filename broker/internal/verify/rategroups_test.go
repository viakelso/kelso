package verify_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// TestOpCallChargesItsRateGroup: every request of an op call takes one request of its route's rate group
// (manifest.CallRateGroup), the budget polls share; past it the call is refused with rate_limited before anything
// is sent, as the ceiling's rate refuses it. A request refused at steps 7–9 costs its group nothing, and a raw
// request on an op's route draws from that op's group.
func TestOpCallChargesItsRateGroup(t *testing.T) {
	editManifest = func(id string, m *manifest.Manifest) {
		if id == fakes.ServiceGitHub {
			m.RateGroups = map[string]manifest.RateGroup{"core": {RPS: 0.2}, "search": {RPS: 0.1}} // bursts 2 and 1
			for i := range m.Ops {
				m.Ops[i].RateGroup = "core"
			}
		}
	}
	defer func() { editManifest = nil }()
	h := newHarness(t)
	groups := ceiling.NewGroups()
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute),
		Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Groups: groups, Outbound: h.out,
		Scanner: testScanner{}, Credentials: h.state, Receipts: h.receipts})
	if err != nil {
		t.Fatal(err)
	}
	h.exec = exec
	r := issueGet()
	call := func(op string) verify.Result { return h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, op, r)), r) }
	// A route mismatch (step 8) takes nothing from the group.
	expectStatus(t, call("github.repo.get@1"), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
	expectStatus(t, call("github.issue.get@1"), brokerv1.ExecResult_OK, "")
	// The raw tier on an op's route draws from the same group.
	raw := h.baseGrant(h.con, ceiling.OpRawHTTP, r)
	expectStatus(t, h.execHTTP(h.sign(h.gk, raw), r), brokerv1.ExecResult_OK, "")
	expectStatus(t, call("github.issue.get@1"), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if n := h.out.count(); n != 2 {
		t.Fatalf("%d requests sent, want 2", n)
	}
	// Another connection has its own budget.
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.conRO, "github.issue.get@1", r)), r), brokerv1.ExecResult_OK, "")
	// The group refills at its rate.
	h.clock.Advance(5 * time.Second)
	expectStatus(t, call("github.issue.get@1"), brokerv1.ExecResult_OK, "")
	expectStatus(t, call("github.issue.get@1"), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	// Polls of the group wait for the calls: they find no room above the calls' reserve.
	m, _ := h.state.Manifests().Get("github", 1)
	if ok, _ := groups.Poll(h.con, &m.Manifest, "core", 1, false, h.clock.Now()); ok {
		t.Fatal("a poll took from a group the calls drained")
	}
}

// groupsHarness is a harness whose executor charges groups, with the GitHub test manifest edited by edit.
func groupsHarness(t *testing.T, edit func(m *manifest.Manifest)) (*harness, *ceiling.Groups) {
	t.Helper()
	editManifest = func(id string, m *manifest.Manifest) {
		if id == fakes.ServiceGitHub {
			edit(m)
		}
	}
	defer func() { editManifest = nil }()
	h := newHarness(t)
	groups := ceiling.NewGroups()
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute),
		Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Groups: groups, Outbound: h.out, Mail: h.mail,
		Scanner: testScanner{}, Credentials: h.state, Receipts: h.receipts})
	if err != nil {
		t.Fatal(err)
	}
	h.exec = exec
	return h, groups
}

// A raw request that matches no op route draws from the raw tier's group (raw.rate_group, or the group of its
// prefix in raw.prefix_rate_groups), and raw GraphQL from graphql.rate_group: the raw tier can't bypass the
// budget the service counts it against. A rate group's refusal carries its wait (retry_after_ms).
func TestRawRequestsChargeTheRawTiersGroup(t *testing.T) {
	h, _ := groupsHarness(t, func(m *manifest.Manifest) {
		// Bursts of one request; one refill takes 10 s.
		m.RateGroups = map[string]manifest.RateGroup{"core": {RPS: 0.1}, "user": {RPS: 0.1}, "gql": {RPS: 0.1}}
		m.Raw.RateGroup = "core"
		m.Raw.PrefixRateGroups = map[string]string{"/user": "user"}
		m.GraphQL = &manifest.GraphQL{Path: "/graphql", SensitiveRoots: []string{}, RateGroup: "gql"}
		for i := range m.Ops {
			m.Ops[i].RateGroup = "core"
		}
	})
	raw := func(r httpReq) verify.Result {
		return h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, ceiling.OpRawHTTP, r)), r)
	}
	commits := httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app/commits",
		header: http.Header{"Accept": {"application/json"}}}
	keys := httpReq{method: http.MethodGet, url: "https://api.github.com/user/keys",
		header: http.Header{"Accept": {"application/json"}}}
	gql := httpReq{method: http.MethodPost, url: "https://api.github.com/graphql",
		header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"query":"{ viewer { login } }"}`)}
	graphql := func() verify.Result {
		g := h.baseGrant(h.con, ceiling.OpRawGraphQL, gql)
		return h.execHTTP(h.sign(h.gk, g), gql)
	}

	expectStatus(t, raw(commits), brokerv1.ExecResult_OK, "")
	res := raw(commits)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if ms := res.Frame.GetRetryAfterMs(); ms != 10_000 {
		t.Fatalf("retry_after_ms %d, want 10000", ms)
	}
	// A typed op of core shares the raw requests' budget.
	call := func() verify.Result {
		r := issueGet()
		return h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), r)
	}
	expectStatus(t, call(), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	// The prefix's group and the GraphQL tier's group are their own budgets.
	expectStatus(t, raw(keys), brokerv1.ExecResult_OK, "")
	expectStatus(t, raw(keys), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	expectStatus(t, graphql(), brokerv1.ExecResult_OK, "")
	expectStatus(t, graphql(), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if n := h.out.count(); n != 3 {
		t.Fatalf("%d requests sent, want 3", n)
	}
	h.clock.Advance(10 * time.Second)
	expectStatus(t, call(), brokerv1.ExecResult_OK, "")
}

// A route's rate group overrides its op's (Slack's per-method tiers), and the calls of connections that share a limit
// (ceiling.Groups.Share, the connections of one Slack app) each go by their own connection's budget.
func TestRouteGroupOverridesAndSharedBudgets(t *testing.T) {
	h, groups := groupsHarness(t, func(m *manifest.Manifest) {
		m.RateGroups = map[string]manifest.RateGroup{"core": {RPS: 0.1}, "issues": {RPS: 0.1}}
		m.Raw.RateGroup = "core"
		for i := range m.Ops {
			m.Ops[i].RateGroup = "core"
			if m.Ops[i].ID == "github.issue.get" {
				m.Ops[i].Routes[0].RateGroup = "issues"
			}
		}
	})
	call := func(con string) verify.Result {
		r := issueGet()
		return h.execHTTP(h.sign(h.gk, h.baseGrant(con, "github.issue.get@1", r)), r)
	}
	expectStatus(t, call(h.con), brokerv1.ExecResult_OK, "")
	expectStatus(t, call(h.con), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	// core is untouched: the route charged issues.
	commits := httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app/commits",
		header: http.Header{"Accept": {"application/json"}}}
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, ceiling.OpRawHTTP, commits)), commits),
		brokerv1.ExecResult_OK, "")
	groups.Share(h.con, "app")
	groups.Share(h.conRO, "app")
	expectStatus(t, call(h.conRO), brokerv1.ExecResult_OK, "")
	expectStatus(t, call(h.conRO), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	h.clock.Advance(10 * time.Second) // 0.1 a second: one request for each
	expectStatus(t, call(h.conRO), brokerv1.ExecResult_OK, "")
	expectStatus(t, call(h.con), brokerv1.ExecResult_OK, "")
	expectStatus(t, call(h.con), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
}

// The executor asks for a connection's shared limit before its request takes from the group: the very first request of a
// connection already counts for the background work of the others.
func TestCallAsksForItsSharedLimitFirst(t *testing.T) {
	h, groups := groupsHarness(t, func(m *manifest.Manifest) {
		m.RateGroups = map[string]manifest.RateGroup{"core": {RPS: 0.1}}
	})
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute),
		Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Groups: groups, Outbound: h.out,
		ShareKey: func(_ context.Context, con string) { groups.Share(con, "user") },
		Scanner:  testScanner{}, Credentials: h.state, Receipts: h.receipts})
	if err != nil {
		t.Fatal(err)
	}
	h.exec = exec
	r := issueGet()
	call := func(con string) verify.Result {
		return h.execHTTP(h.sign(h.gk, h.baseGrant(con, "github.issue.get@1", r)), r)
	}
	expectStatus(t, call(h.con), brokerv1.ExecResult_OK, "")
	expectStatus(t, call(h.conRO), brokerv1.ExecResult_OK, "")
	groups.Share("con_other", "user")
	m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 0.1}}}
	if err := groups.Background("con_other", m, "core", 1, h.clock.Now()); ceiling.RetryAfter(err) != 10*time.Second {
		t.Fatalf("background work beside two calls: %v (wait %v)", err, ceiling.RetryAfter(err))
	}
}

// The mail connector's imap group has ceiling_rate: its calls run at the connection's ceiling rate, not at the
// manifest's 5 a second with a burst of 20. A connection whose ceiling allows 1000 at once makes 100 calls in a
// row; one whose ceiling allows 3 at once is refused by the group's budget (and the limiter) after 3.
func TestMailGroupRunsAtTheCeilingRate(t *testing.T) {
	h, groups := groupsHarness(t, func(*manifest.Manifest) {})
	con := h.mailCon(brokerlocal.AccessRead, nil) // ceiling 1000 a second, burst 1000
	r := mailReq{verb: mailwire.VerbList}
	for range 100 {
		expectStatus(t, h.execMail(h.sign(h.gk, h.mailGrant(con, "mail.folder.list@1", r, "read")), r), brokerv1.ExecResult_OK, "")
	}
	m, _ := h.state.Manifests().Get("mail", 1)
	slow := m.Manifest.ForConnection(brokerlocal.Rate{RPS: 1, Burst: 3, Concurrency: 1})
	for i := range 3 {
		if err := groups.Call("con_slow", slow, "imap", h.clock.Now()); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	if err := groups.Call("con_slow", slow, "imap", h.clock.Now()); ceiling.RetryAfter(err) <= 0 {
		t.Fatalf("the fourth call past a burst of 3: %v", err)
	}
}

// An op marked background takes at most half of its group and is never held for a token: calls keep the rest.
func TestBackgroundOpTakesItsShare(t *testing.T) {
	h, _ := groupsHarness(t, func(m *manifest.Manifest) {
		m.RateGroups = map[string]manifest.RateGroup{"core": {RPS: 0.2, Burst: 4}}
		for i := range m.Ops {
			m.Ops[i].RateGroup = "core"
			m.Ops[i].Background = m.Ops[i].ID == "github.issue.get"
		}
	})
	r := issueGet()
	read := func(op string) verify.Result { return h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, op, r)), r) }
	for range 2 {
		expectStatus(t, read("github.issue.get@1"), brokerv1.ExecResult_OK, "")
	}
	res := read("github.issue.get@1")
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if ms := res.Frame.GetRetryAfterMs(); ms != 10_000 { // one request at half of 0.2 a second
		t.Fatalf("retry_after_ms %d, want 10000", ms)
	}
	if n := h.out.count(); n != 2 {
		t.Fatalf("%d requests sent, want 2", n)
	}
	// A raw request on the same route is a call of its own.
	for range 2 {
		expectStatus(t, read(ceiling.OpRawHTTP), brokerv1.ExecResult_OK, "")
	}
}

// A request takes its route's cost from the group, a raw one on the same route the most it can cost there.
func TestRequestsTakeTheirCost(t *testing.T) {
	h, _ := groupsHarness(t, func(m *manifest.Manifest) {
		m.RateGroups = map[string]manifest.RateGroup{"core": {RPS: 1, Burst: 10}}
		for i := range m.Ops {
			m.Ops[i].RateGroup = "core"
			if m.Ops[i].ID == "github.issue.get" {
				m.Ops[i].RateCost, m.Ops[i].Routes[0].RawRateCost = 3, 7
			}
		}
	})
	r := issueGet()
	do := func(op string) verify.Result { return h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, op, r)), r) }
	expectStatus(t, do("github.issue.get@1"), brokerv1.ExecResult_OK, "")
	expectStatus(t, do(ceiling.OpRawHTTP), brokerv1.ExecResult_OK, "") // 3 + 7 of 10
	res := do("github.issue.get@1")
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if ms := res.Frame.GetRetryAfterMs(); ms != 3000 {
		t.Fatalf("retry_after_ms %d, want 3000", ms)
	}
}

// Background work takes its route's cost too: of a burst of 10 it may use half, so a second read that costs 3 waits.
func TestBackgroundTakesItsCost(t *testing.T) {
	h, _ := groupsHarness(t, func(m *manifest.Manifest) {
		m.RateGroups = map[string]manifest.RateGroup{"core": {RPS: 1, Burst: 10}}
		for i := range m.Ops {
			m.Ops[i].RateGroup = "core"
			if m.Ops[i].ID == "github.issue.get" {
				m.Ops[i].RateCost, m.Ops[i].Background = 3, true
			}
		}
	})
	r := issueGet()
	do := func() verify.Result { return h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, backgroundRead, r)), r) }
	expectStatus(t, do(), brokerv1.ExecResult_OK, "")
	expectStatus(t, do(), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
}
