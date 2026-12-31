package ceiling_test

import (
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

const (
	usrA = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	usrB = "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	agtA = "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	appA = "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func rec(c brokerlocal.Ceiling) brokerlocal.ConnectionRecord {
	return brokerlocal.ConnectionRecord{ID: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Ceiling: c, Status: brokerlocal.StatusActive}
}

func httpGrant(op, kind string) grant.Grant {
	return grant.Grant{Act: grant.Action{K: grant.ActionHTTP, Op: op}, Cls: grant.Class{Kind: kind}, Chain: grant.Chain{Root: usrA}}
}

func TestCheck(t *testing.T) {
	rw := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.issue.*"}, Raw: brokerlocal.TierRead,
		MCP: brokerlocal.TierRead, Rate: brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 1}}
	ro := rw
	ro.Access = brokerlocal.AccessRead
	personal := rw
	personal.RootPrincipals = []string{usrB}
	rawAllow := rw
	rawAllow.Raw = brokerlocal.TierAllow
	mcp := func(kind, egress string) grant.Grant {
		return grant.Grant{Act: grant.Action{K: grant.ActionMCP, Egress: egress}, Cls: grant.Class{Kind: kind}, Chain: grant.Chain{Root: usrA}}
	}
	opTool := func(op, kind string) grant.Grant {
		g := mcp(kind, kind)
		g.Act.Op = op
		return g
	}
	noMCP := rw
	noMCP.MCP = brokerlocal.TierDeny
	cases := []struct {
		name string
		c    brokerlocal.Ceiling
		g    grant.Grant
		ok   bool
	}{
		{"op covered", rw, httpGrant("github.issue.get@1", "read"), true},
		{"write op on rw", rw, httpGrant("github.issue.comment.create@1", "write"), true},
		{"write op on read", ro, httpGrant("github.issue.comment.create@1", "write"), false},
		{"op not covered", rw, httpGrant("github.repo.list@1", "read"), false},
		{"sibling noun", rw, httpGrant("github.issues.list@1", "read"), false},
		{"bad op ref", rw, httpGrant("github.issue.get", "read"), false},
		{"raw read on read tier", rw, httpGrant(ceiling.OpRawHTTP, "read"), true},
		{"raw write on read tier", rw, httpGrant(ceiling.OpRawHTTP, "write"), false},
		{"raw write on allow", rawAllow, httpGrant(ceiling.OpRawHTTP, "write"), true},
		{"raw write on allow, read access", func() brokerlocal.Ceiling { c := rawAllow; c.Access = brokerlocal.AccessRead; return c }(), httpGrant(ceiling.OpRawHTTP, "write"), false},
		// A GraphQL read passes step 6 on a read tier; step 8 holds it to a pinned query (verify).
		{"graphql read on read tier", rw, httpGrant(ceiling.OpRawGraphQL, "read"), true},
		{"graphql write on read tier", rw, httpGrant(ceiling.OpRawGraphQL, "write"), false},
		{"graphql write on allow", rawAllow, httpGrant(ceiling.OpRawGraphQL, "write"), true},
		{"graphql read on allow, read access", func() brokerlocal.Ceiling { c := rawAllow; c.Access = brokerlocal.AccessRead; return c }(), httpGrant(ceiling.OpRawGraphQL, "read"), true},
		{"graphql write on allow, read access", func() brokerlocal.Ceiling { c := rawAllow; c.Access = brokerlocal.AccessRead; return c }(), httpGrant(ceiling.OpRawGraphQL, "write"), false},
		{"graphql on deny", func() brokerlocal.Ceiling { c := rw; c.Raw = brokerlocal.TierDeny; return c }(), httpGrant(ceiling.OpRawGraphQL, "read"), false},
		{"root not listed", personal, httpGrant("github.issue.get@1", "read"), false},
		{"mcp read", rw, mcp("read", "read"), true},
		{"mcp write egress on read tier", rw, mcp("read", "write"), false},
		{"mcp deny", func() brokerlocal.Ceiling { c := rw; c.MCP = brokerlocal.TierDeny; return c }(), mcp("read", "read"), false},
		{"op's tool, mcp denied", noMCP, opTool("github.issue.get@1", "read"), true},
		{"op's tool, op not covered", rw, opTool("github.repo.list@1", "read"), false},
		{"op's tool, bad op ref", rw, opTool("mcp", "read"), false},
		{"op's write tool", noMCP, opTool("github.issue.create@1", "write"), true},
		{"op's write tool, read access", ro, opTool("github.issue.create@1", "write"), false},
		{"credential", ro, grant.Grant{Act: grant.Action{K: grant.ActionCredential, Op: "check"}, Cls: grant.Class{Kind: "write"}}, true},
		{"unknown class", rw, httpGrant("github.issue.get@1", "maybe"), false},
		{"unknown action", rw, grant.Grant{Act: grant.Action{K: "nope"}, Cls: grant.Class{Kind: "read"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ceiling.Check(rec(tc.c), tc.g, false)
			if (err == nil) != tc.ok {
				t.Fatalf("Check = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && grant.RefusalCode(err) != grant.RefusalCeilingDenied {
				t.Fatalf("code %q", grant.RefusalCode(err))
			}
		})
	}
	r := rec(rw)
	r.Status = brokerlocal.StatusDisabled
	if ceiling.Check(r, httpGrant("github.issue.get@1", "read"), false) == nil {
		t.Fatal("disabled connection ran a grant")
	}
}

// Who isn't on a shared connection's list is refused, of whatever kind.
func TestCheckListedRoots(t *testing.T) {
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"github.issue.*"}, Raw: brokerlocal.TierDeny,
		MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 1}}
	g := httpGrant("github.issue.get@1", "read")
	for _, listed := range []string{usrA, agtA, appA} {
		c.RootPrincipals = []string{listed}
		for _, root := range []string{usrA, agtA, appA} {
			g.Chain.Root = root
			err := ceiling.Check(rec(c), g, false)
			if root == listed && err != nil || root != listed && grant.RefusalCode(err) != grant.RefusalCeilingDenied {
				t.Errorf("only %s is listed, the chain starts at %s: %v", listed, root, err)
			}
		}
	}
}

// A personal connection runs only chains rooted at its owner, whether or not its ceiling lists root_principals
// (14 Shared and personal connections); a credential flow the broker's local operator began is rooted at the
// broker itself and passes.
func TestCheckPersonalBinding(t *testing.T) {
	rw := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.issue.*"}, Raw: brokerlocal.TierRead,
		MCP: brokerlocal.TierRead, Rate: brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 1}}
	p := rec(rw)
	p.Scope, p.Owner = brokerlocal.ScopePersonal, usrB
	g := httpGrant("github.issue.get@1", "read") // rooted at usrA
	if err := ceiling.Check(p, g, false); grant.RefusalCode(err) != grant.RefusalCeilingDenied {
		t.Fatalf("another user's chain on a personal connection without root_principals: %v", err)
	}
	g.Chain.Root = usrB
	if err := ceiling.Check(p, g, false); err != nil {
		t.Fatalf("the owner's chain: %v", err)
	}
	// root_principals can't admit anyone else on a personal connection.
	p.Ceiling.RootPrincipals = []string{usrA, usrB}
	g.Chain.Root = usrA
	if ceiling.Check(p, g, false) == nil {
		t.Fatal("root_principals admitted a non-owner on a personal connection")
	}
	for _, root := range []string{agtA, appA} {
		p.Ceiling.RootPrincipals = []string{usrB, root}
		g.Chain.Root = root
		if err := ceiling.Check(p, g, false); grant.RefusalCode(err) != grant.RefusalCeilingDenied {
			t.Fatalf("a chain that starts at %s on a personal connection that lists it: %v", root, err)
		}
	}
	g.Chain.Root = usrA
	noOwner := p
	noOwner.Owner = ""
	noOwner.Ceiling.RootPrincipals = nil
	if ceiling.Check(noOwner, g, false) == nil {
		t.Fatal("a personal record without an owner ran a grant")
	}
	// A compromised gateway can sign any chain root, the broker's own id included: that admits nothing. Only an
	// oauth.complete of a flow the broker's local operator began (localFlow, from the state the broker holds) runs
	// under a chain not rooted at the owner.
	const brk = "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, op := range []string{"put", "rotate", "check", "oauth.begin", "oauth.complete"} {
		cred := grant.Grant{Aud: brk, Act: grant.Action{K: grant.ActionCredential, Op: op}, Cls: grant.Class{Kind: "write"},
			Chain: grant.Chain{Root: brk}}
		if ceiling.Check(p, cred, false) == nil {
			t.Fatalf("a broker-rooted %s on a personal connection ran without a local flow", op)
		}
		err := ceiling.Check(p, cred, true)
		if (err == nil) != (op == "oauth.complete") {
			t.Fatalf("%s with a local flow: %v", op, err)
		}
	}
	h := grant.Grant{Aud: brk, Act: grant.Action{K: grant.ActionHTTP, Op: "github.issue.get@1"}, Cls: grant.Class{Kind: "read"},
		Chain: grant.Chain{Root: brk}}
	if ceiling.Check(p, h, true) == nil {
		t.Fatal("a call rooted at the broker ran on a personal connection")
	}
}

// Property: a ceiling the broker accepted as narrower never allows a grant the wider one refuses.
func TestPropertyNarrowerAllowsLess(t *testing.T) {
	pats := []string{"*", "github.*", "github.issue.*", "github.issue.get", "github.repo.*", "slack.*"}
	tiers := []string{brokerlocal.TierDeny, brokerlocal.TierRead, brokerlocal.TierAllow}
	genC := rapid.Custom(func(t *rapid.T) brokerlocal.Ceiling {
		c := brokerlocal.Ceiling{Access: rapid.SampledFrom([]string{brokerlocal.AccessRead, brokerlocal.AccessReadWrite}).Draw(t, "a"),
			Ops: rapid.SliceOfNDistinct(rapid.SampledFrom(pats), 0, 3, rapid.ID[string]).Draw(t, "ops"),
			Raw: rapid.SampledFrom(tiers).Draw(t, "raw"), MCP: rapid.SampledFrom(tiers).Draw(t, "mcp"),
			Rate: brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 1}}
		if rapid.Bool().Draw(t, "roots") {
			c.RootPrincipals = rapid.SliceOfNDistinct(rapid.SampledFrom([]string{usrA, usrB}), 1, 2, rapid.ID[string]).Draw(t, "r")
		}
		return c
	})
	ops := []string{"github.issue.get@1", "github.issue.comment.create@1", "github.repo.list@2", "slack.message.post@1",
		ceiling.OpRawHTTP, ceiling.OpRawGraphQL}
	rapid.Check(t, func(t *rapid.T) {
		wide, narrow := genC.Draw(t, "wide"), genC.Draw(t, "narrow")
		if ok, _ := brokerlocal.CeilingNarrowing(wide, narrow); !ok {
			t.Skip("not narrower")
		}
		g := httpGrant(rapid.SampledFrom(ops).Draw(t, "op"), rapid.SampledFrom([]string{"read", "write"}).Draw(t, "kind"))
		g.Chain.Root = rapid.SampledFrom([]string{usrA, usrB}).Draw(t, "root")
		if ceiling.Check(rec(narrow), g, false) == nil && ceiling.Check(rec(wide), g, false) != nil {
			t.Fatalf("narrower ceiling allows what the wider refuses")
		}
	})
}

func TestLimiter(t *testing.T) {
	clock := testkit.NewClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	l := ceiling.NewLimiter(clock.Now, 3)
	r := brokerlocal.Rate{RPS: 2, Burst: 2, Concurrency: 2}
	rel1, err := l.Acquire("a", r)
	if err != nil {
		t.Fatal(err)
	}
	rel2, err := l.Acquire("a", r)
	if err != nil {
		t.Fatal(err)
	}
	// Concurrency 2 reached.
	if _, err := l.Acquire("a", r); grant.RefusalCode(err) != grant.RefusalRateLimited {
		t.Fatalf("concurrency: %v", err)
	}
	rel1()
	rel1() // idempotent
	// Burst exhausted: rate.
	if _, err := l.Acquire("a", r); grant.RefusalCode(err) != grant.RefusalRateLimited {
		t.Fatalf("burst: %v", err)
	}
	clock.Advance(500 * time.Millisecond) // one token
	rel3, err := l.Acquire("a", r)
	if err != nil {
		t.Fatal(err)
	}
	// Broker-wide cap 3: two in flight on a, one on b, then refused on c.
	relB, err := l.Acquire("b", r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire("c", r); grant.RefusalCode(err) != grant.RefusalRateLimited {
		t.Fatalf("broker cap: %v", err)
	}
	if l.Inflight() != 3 {
		t.Fatalf("inflight %d", l.Inflight())
	}
	rel2()
	rel3()
	relB()
	if l.Inflight() != 0 {
		t.Fatalf("inflight after release %d", l.Inflight())
	}
	// A narrowed rate applies at once; tokens above a lowered burst are dropped.
	clock.Advance(time.Hour)
	if _, err := l.Acquire("b", brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 5}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire("b", brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 5}); grant.RefusalCode(err) != grant.RefusalRateLimited {
		t.Fatalf("lowered burst: %v", err)
	}
}
