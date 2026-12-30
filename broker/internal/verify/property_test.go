package verify_test

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"pgregory.net/rapid"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

// counter is a spy handler: every call counts as network activity.
type counter struct {
	mu    sync.Mutex
	calls int
}

func (c *counter) hit() {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
}

func (c *counter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

type spyMCP struct{ counter }

func (m *spyMCP) Call(context.Context, brokerlocal.ConnectionRecord, grant.Grant, *brokerv1.McpCall) (*verify.MCPResult, error) {
	m.hit()
	return &verify.MCPResult{Result: []byte(`{}`)}, nil
}

type spyStreams struct{ counter }

func (s *spyStreams) Control(context.Context, brokerlocal.ConnectionRecord, grant.Grant, *brokerv1.StreamControl) error {
	s.hit()
	return nil
}

// propEnv is a harness with every handler spied on: the outbound, the prober, MCP and streams.
type propEnv struct {
	h       *harness
	exec    *verify.Executor
	mcp     *spyMCP
	streams *spyStreams
	conOff  string // a disabled connection: every action fails the ceiling
	n       int
}

func newPropEnv(t testing.TB) *propEnv {
	h := newHarness(t)
	p := &propEnv{h: h, mcp: &spyMCP{}, streams: &spyStreams{}}
	p.exec = h.withHandlers(t, p.mcp, p.streams)
	wide := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.*"}, Raw: brokerlocal.TierAllow,
		MCP: brokerlocal.TierAllow, Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &wide})
	if err != nil {
		t.Fatal(err)
	}
	off := brokerlocal.StatusDisabled
	if _, err := h.state.LocalEditConnection(h.ctx, rec.ID, state.LocalEdit{Status: &off}); err != nil {
		t.Fatal(err)
	}
	p.conOff = rec.ID
	return p
}

// network is every call that could leave the broker.
func (p *propEnv) network() int {
	return p.h.out.count() + p.h.prober.count() + p.mcp.count() + p.streams.count()
}

// The action kinds the property draws.
const (
	actHTTP   = "http"
	actCheck  = "credential.check"
	actRotate = "credential.rotate"
	actMCP    = "mcp"
	actStream = "stream"
)

// variant is one way to break one check, with the refusal it must produce.
type variant struct {
	name string
	code string
	only []string // the action kinds it applies to (all if empty)
}

// faults lists, per step of the verification order, the ways to break it.
var faults = [][]variant{
	1: {{"rogue key", grant.RefusalUnknownKid, nil}, {"bad signature", grant.RefusalGrantInvalid, nil}},
	2: {{"audience", grant.RefusalWrongAudience, nil}, {"workspace", grant.RefusalWrongAudience, nil}},
	3: {{"past", grant.RefusalGrantExpired, nil}, {"future", grant.RefusalGrantExpired, nil}},
	4: {{"replay", grant.RefusalGrantReplayed, nil}},
	5: {{"unknown connection", grant.RefusalConnectionUnknown, nil}, {"store closed", grant.RefusalStoreUnavailable, nil}},
	6: {{"disabled connection", grant.RefusalCeilingDenied, nil}, {"concurrency", grant.RefusalRateLimited, nil}},
	7: {
		{"url", grant.RefusalRequestMismatch, []string{actHTTP}},
		{"header", grant.RefusalRequestMismatch, []string{actHTTP}},
		{"slot", grant.RefusalRequestMismatch, []string{actCheck}},
		{"op", grant.RefusalRequestMismatch, []string{actCheck}},
		{"local op", grant.RefusalLocalOnly, []string{actCheck}},
		{"oauth state", grant.RefusalStateMismatch, []string{actCheck}},
		{"no change", grant.RefusalChangeRequired, []string{actRotate}},
		{"app slot", grant.RefusalLocalOnly, []string{actCheck}},
		{"arguments", grant.RefusalRequestMismatch, []string{actMCP}},
		{"tool", grant.RefusalRequestMismatch, []string{actMCP}},
		{"stream kind", grant.RefusalRequestMismatch, []string{actStream}},
	},
	8: {{"route", grant.RefusalRouteMismatch, []string{actHTTP}}},
	9: {{"evidence", grant.RefusalEvidenceUnsupported, nil}},
}

func applies(v variant, kind string) bool {
	if len(v.only) == 0 {
		return true
	}
	for _, k := range v.only {
		if k == kind {
			return true
		}
	}
	return false
}

// Property (06 Verification order, 17 Testing): for every action kind, a request that fails any check makes no
// network call (no outbound request, no identity probe, no MCP call, no stream change), and the refusal names the
// earliest failing check. With no fault, the action runs and makes exactly one call.
func TestPropertyCheckOrder(t *testing.T) {
	shared := newPropEnv(t)
	rapid.Check(t, func(rt *rapid.T) {
		kind := rapid.SampledFrom([]string{actHTTP, actCheck, actRotate, actMCP, actStream}).Draw(rt, "kind")
		clean := rapid.IntRange(0, 4).Draw(rt, "clean") == 0
		on := map[int]string{}
		want := ""
		for step := 1; step < len(faults); step++ {
			var vs []variant
			for _, v := range faults[step] {
				if applies(v, kind) {
					vs = append(vs, v)
				}
			}
			if clean || len(vs) == 0 || !rapid.Bool().Draw(rt, fmt.Sprintf("fault %d", step)) {
				continue
			}
			v := rapid.SampledFrom(vs).Draw(rt, fmt.Sprintf("variant %d", step))
			on[step] = v.name
			if want == "" {
				want = v.code
			}
		}
		p := shared
		if on[5] == "store closed" {
			p = newPropEnv(t)
		}
		runCase(rt, p, kind, on, want)
	})
}

func runCase(rt *rapid.T, p *propEnv, kind string, on map[int]string, want string) {
	h := p.h
	p.n++
	h.clock.Advance(2 * time.Second) // refills the rate limiter's buckets
	con := h.con
	if kind == actMCP {
		con = h.conMCP
	}
	base := con
	if on[6] == "disabled connection" {
		con = p.conOff
	}
	if on[5] == "unknown connection" {
		con = "con_zzzzzzzzzzzzzzzzzzzzzzzzzz"
	}
	r := issueGet()
	g := h.baseGrant(con, "github.issue.get@1", r)
	req := &brokerv1.ExecRequest{ExecId: "p"}
	var body []byte
	switch kind {
	case actHTTP:
		if on[8] == "route" {
			g = h.baseGrant(con, "github.repo.get@1", r)
		}
		if on[7] == "url" {
			r.url = "https://api.github.com/repos/acme/app/issues/2"
		}
		if on[7] == "header" {
			r.header = http.Header{"Accept": {"application/json"}, "X-Extra": {"1"}}
		}
		req.Action = &brokerv1.ExecRequest_Http{Http: r.proto()}
		body = r.body
	case actCheck:
		g.Act = grant.Action{K: grant.ActionCredential, Op: state.OpCheck, Slot: "default"}
		g.Cls = grant.Class{Kind: "write", Eff: []grant.Effect{}}
		a := &brokerv1.CredentialAction{Op: state.OpCheck, Slot: "default"}
		switch on[7] {
		case "slot":
			a.Slot = "oauth"
		case "op":
			a.Op = state.OpDelete
		case "local op":
			g.Act.Op, a.Op = state.OpDelete, state.OpDelete
		case "oauth state":
			sh := [32]byte{1}
			g.Act.Op, g.Act.SH = state.OpOAuthComplete, sh[:]
			a.Op, a.OauthState, a.OauthCode = state.OpOAuthComplete, "brk.con.state", "code"
		case "app slot": // the OAuth app's secret is set over the tunnel (put, rotate), never probed or read
			g.Act.Slot, a.Slot = brokerlocal.SlotApp, brokerlocal.SlotApp
		}
		req.Action = &brokerv1.ExecRequest_Credential{Credential: a}
	case actRotate:
		change := fmt.Sprintf("chg_p%d", p.n)
		if on[5] != "store closed" {
			secret := canary.GitHubPAT(change)
			h.prober.mu.Lock()
			h.prober.m[secret] = account
			h.prober.mu.Unlock()
			sealed, err := hpke.Seal(h.sealPub, workspace, h.brokerID, h.con, "default", h.destination(), []byte(secret))
			if err != nil {
				rt.Fatal(err)
			}
			if o := h.state.Apply(h.ctx, &brokerv1.ChangeProposal{ChangeId: change, Kind: state.KindCredential,
				ConnectionId: h.con, Slot: "default", Sealed: sealed}); o != nil {
				rt.Fatalf("proposal: %v", o)
			}
		}
		slot := "default"
		if on[7] == "no change" {
			change = "chg_none"
		}
		g.Act = grant.Action{K: grant.ActionCredential, Op: state.OpRotate, Slot: slot, Change: change}
		g.Cls = grant.Class{Kind: "write", Eff: []grant.Effect{}}
		req.Action = &brokerv1.ExecRequest_Credential{Credential: &brokerv1.CredentialAction{Op: state.OpRotate, Slot: slot, ChangeId: change}}
	case actMCP:
		c, mg := h.mcpCall()
		mg.Con = con
		g = mg
		switch on[7] {
		case "arguments":
			c.Arguments = []byte(`{"q":"y"}`)
		case "tool":
			c.Tool = "other"
		}
		req.Action = &brokerv1.ExecRequest_Mcp{Mcp: c}
	case actStream:
		g.Act = grant.Action{K: grant.ActionStream, Op: "start", Kind: "slack.socket_mode"}
		g.Cls = grant.Class{Kind: "read", Eff: []grant.Effect{}}
		c := &brokerv1.StreamControl{Op: "start", Kind: "slack.socket_mode"}
		if on[7] == "stream kind" {
			c.Kind = "other"
		}
		req.Action = &brokerv1.ExecRequest_Stream{Stream: c}
	}
	if on[4] == "replay" {
		// Use the gid once with a grant that passes steps 1–4 and stops at step 5.
		pre := h.baseGrant("con_yyyyyyyyyyyyyyyyyyyyyyyyyy", "github.issue.get@1", issueGet())
		pre.Gid = g.Gid
		pr := issueGet()
		res := p.exec.Exec(h.ctx, &brokerv1.ExecRequest{Grant: h.sign(h.gk, pre), Action: &brokerv1.ExecRequest_Http{Http: pr.proto()}}, nil)
		if c := res.Frame.GetRefusal(); c != grant.RefusalConnectionUnknown && c != grant.RefusalStoreUnavailable {
			rt.Fatalf("pre-use: %s", c)
		}
	}
	switch on[2] {
	case "audience":
		g.Aud = "brk_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	case "workspace":
		g.Wsp = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	}
	switch on[3] {
	case "past":
		g.Iat, g.Exp = g.Iat-300, g.Exp-300
	case "future":
		g.Iat, g.Exp = g.Iat+60, g.Exp+60
	}
	if on[9] != "" {
		g.Appr = []cbor.RawMessage{{0xa0}}
	}
	signer := h.gk
	if on[1] == "rogue key" {
		signer = h.rogue
	}
	req.Grant = h.sign(signer, g)
	if on[1] == "bad signature" {
		req.Grant[len(req.Grant)-1] ^= 1
	}
	if on[6] == "concurrency" {
		rec, _, err := h.state.Record(base)
		if err != nil {
			rt.Fatal(err)
		}
		for range rec.Ceiling.Rate.Concurrency {
			release, err := h.limiter.Acquire(base, rec.Ceiling.Rate)
			if err != nil {
				break
			}
			defer release()
		}
	}
	if on[5] == "store closed" {
		_ = h.st.Close()
	}
	before := p.network()
	res := p.exec.Exec(h.ctx, req, body)
	calls := p.network() - before
	if want == "" {
		if res.Frame.GetStatus() != brokerv1.ExecResult_OK || calls != 1 {
			rt.Fatalf("clean %s: %s/%s, %d calls", kind, res.Frame.GetStatus(), res.Frame.GetRefusal(), calls)
		}
		return
	}
	if calls != 0 {
		rt.Fatalf("refused %s (%s) made %d network calls", kind, want, calls)
	}
	if res.Frame.GetStatus() != brokerv1.ExecResult_REFUSED || res.Frame.GetRefusal() != want {
		rt.Fatalf("%s %v: got %s/%s, want REFUSED/%s", kind, on, res.Frame.GetStatus(), res.Frame.GetRefusal(), want)
	}
}

// FuzzExec feeds arbitrary grants and requests to the executor: it must never panic and, since no fuzzed grant
// carries a valid signature of the pinned key, never call the outbound.
func FuzzExec(f *testing.F) {
	h := newHarness(f)
	r := issueGet()
	f.Add(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), "GET", r.url, []byte(nil), "default")
	f.Add(h.sign(h.rogue, h.baseGrant(h.con, "github.issue.get@1", r)), "POST", "https://api.github.com/user", []byte("{}"), "app")
	f.Add([]byte{0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40}, "GET", "", []byte{}, "")
	f.Fuzz(func(t *testing.T, g []byte, method, url string, body []byte, slot string) {
		before := h.out.count()
		res := h.exec.Exec(h.ctx, &brokerv1.ExecRequest{Grant: g, Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
			Method: method, Url: url, BodySize: uint64(len(body)), CredentialSlot: slot}}}, body)
		if res.Frame == nil {
			t.Fatal("no frame")
		}
		if res.Frame.GetStatus() != brokerv1.ExecResult_OK && h.out.count() != before {
			t.Fatal("a refused request reached the outbound")
		}
	})
}
