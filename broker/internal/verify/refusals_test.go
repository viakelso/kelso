package verify_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func (h *harness) receiptEntries() int {
	var n int
	_ = h.st.View(func(tx *store.Tx) error { n, _ = tx.LogSize(store.ReceiptLog); return nil })
	return n
}

func (h *harness) tallies(t *testing.T) []receipts.Tally {
	t.Helper()
	ex, err := h.receipts.Export(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receipts.Verify(ex, h.idPub); err != nil {
		t.Fatal(err)
	}
	var out []receipts.Tally
	for _, b := range ex.Entries {
		e, err := receipts.Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		if e.Tally != nil {
			out = append(out, *e.Tally)
		}
	}
	return out
}

// A gateway resending one grant (or old expired ones) can't grow the receipt log one entry per request.
func TestReplayFloodDoesNotGrowReceiptLog(t *testing.T) {
	h := newHarness(t)
	r := issueGet()
	signed := h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r))
	expectStatus(t, h.execHTTP(signed, r), brokerv1.ExecResult_OK, "")
	g := h.baseGrant(h.con, "github.issue.get@1", r)
	g.Iat -= 120
	g.Exp -= 120
	expired := h.sign(h.gk, g)
	before := h.receiptEntries()
	for range 1000 {
		res := h.execHTTP(signed, r)
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalGrantReplayed)
		if len(res.Frame.GetReceipt()) != 0 {
			t.Fatal("a replay got a receipt of its own")
		}
		expectStatus(t, h.execHTTP(expired, r), brokerv1.ExecResult_REFUSED, grant.RefusalGrantExpired)
	}
	if n := h.receiptEntries(); n != before {
		t.Fatalf("a replay flood grew the receipt log from %d to %d entries", before, n)
	}
	// The refusals are not lost: one tally counts them, in the verified chain.
	ts := h.tallies(t)
	if len(ts) != 1 || ts[0].Counts[grant.RefusalGrantReplayed] != 1000 || ts[0].Counts[grant.RefusalGrantExpired] != 1000 {
		t.Fatalf("tallies %+v", ts)
	}
	if h.out.count() != 1 {
		t.Fatalf("outbound %d", h.out.count())
	}
}

// Fresh grants refused before the rate limiter (steps 5 and 6) get receipts within a broker-wide budget.
func TestPreLimiterRefusalsAreBudgeted(t *testing.T) {
	h := newHarness(t)
	r := issueGet()
	const n = verify.RefusalReceiptBurst + 50
	receipted := 0
	for range n {
		res := h.execHTTP(h.sign(h.gk, h.baseGrant("con_zzzzzzzzzzzzzzzzzzzzzzzzzz", "github.issue.get@1", r)), r)
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalConnectionUnknown)
		if len(res.Frame.GetReceipt()) > 0 {
			receipted++
		}
	}
	if receipted != verify.RefusalReceiptBurst {
		t.Fatalf("%d of %d refusals got receipts", receipted, n)
	}
	ts := h.tallies(t)
	if len(ts) != 1 || ts[0].Counts[grant.RefusalConnectionUnknown] != n-verify.RefusalReceiptBurst {
		t.Fatalf("tallies %+v", ts)
	}
}

// No tunnel credential action touches the OAuth app's client secret, and the slot must be the connection's.
func TestCredentialActionsAppSlot(t *testing.T) {
	h := newHarness(t)
	appSecret := canary.ClientSecret("app")
	h.prober.mu.Lock()
	h.prober.m[appSecret] = "9999"
	h.prober.mu.Unlock()
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: h.con, Slot: brokerlocal.SlotApp,
		Kind: store.KindApp, Secret: []byte(appSecret), ClientID: "Iv1.abc"}); err != nil {
		t.Fatal(err)
	}
	calls := h.prober.count()
	for _, op := range []string{"check", "put", "rotate", "oauth.begin", "oauth.complete", "delete"} {
		a := grant.Action{K: grant.ActionCredential, Op: op, Slot: brokerlocal.SlotApp}
		ca := &brokerv1.CredentialAction{Op: op, Slot: brokerlocal.SlotApp}
		switch op {
		case "put", "rotate":
			a.Change, ca.ChangeId = "chg_1", "chg_1"
		case "oauth.complete":
			sh := sha256.Sum256([]byte("brk.con.state"))
			a.SH, ca.OauthState = sh[:], "brk.con.state"
		}
		res := h.execCred(h.credGrant(a), ca)
		// put and rotate may set the app slot (a sealed app credential), so without a held change they are
		// change_required; nothing else reads, probes or signs in with the app secret over the tunnel.
		want := grant.RefusalLocalOnly
		if op == "put" || op == "rotate" {
			want = grant.RefusalChangeRequired
		}
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, want)
	}
	res := h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "check", Slot: "nope"}),
		&brokerv1.CredentialAction{Op: "check", Slot: "nope"})
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch)
	if h.prober.count() != calls {
		t.Fatal("a refused credential action reached the prober")
	}
}

// mcpEcho answers every tool call with a result that echoes the injected secret.
type mcpEcho struct{ secret []byte }

func (m mcpEcho) Call(context.Context, brokerlocal.ConnectionRecord, grant.Grant, *brokerv1.McpCall) (*verify.MCPResult, error) {
	return &verify.MCPResult{Result: []byte(`{"token":"` + string(m.secret) + `"}`), Injected: [][]byte{append([]byte(nil), m.secret...)}}, nil
}

// MCP tool results go through the leak scan.
func TestMCPResultIsScanned(t *testing.T) {
	h := newHarness(t)
	secret := []byte(canary.GitHubPAT("mcp"))
	exec := h.withMCP(t, mcpEcho{secret: secret})
	res := h.execMCP(exec)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	out := res.Frame.GetMcp().GetResult()
	for _, f := range forms(secret) {
		if len(f) > 0 && bytes.Contains(out, f) {
			t.Fatal("an MCP result carried the injected secret")
		}
	}
	rc, err := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
	if err != nil || rc.Scrub == 0 {
		t.Fatalf("receipt %+v %v", rc, err)
	}
}

// Every Content-Encoding line and value counts; a compressed or coded body never skips the scan.
func TestResponseEncodings(t *testing.T) {
	user := httpReq{method: http.MethodGet, url: "https://api.github.com/user"}
	cases := map[string]http.Header{
		"two lines":         {"Content-Encoding": {"identity", "gzip"}},
		"comma list":        {"Content-Encoding": {"identity, gzip"}},
		"unknown":           {"Content-Encoding": {"br"}},
		"transfer encoding": {"Transfer-Encoding": {"gzip, chunked"}},
	}
	for name, hdr := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.out.answer = func(_ verify.Call, s []byte) (*verify.Response, error) {
				return &verify.Response{Status: 200, Header: hdr, Body: []byte(`{"id":1001}`), Injected: [][]byte{s}}, nil
			}
			res := h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.user.get@1", user)), user)
			expectStatus(t, res, brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
		})
	}
}

// withMCP returns an executor with an MCP handler, and adds a connection whose ceiling allows MCP tools.
func (h *harness) withMCP(t testing.TB, m verify.MCP) *verify.Executor {
	return h.withHandlers(t, m, nil)
}

// withHandlers is withMCP with a streams handler too.
func (h *harness) withHandlers(t testing.TB, m verify.MCP, st verify.Streams) *verify.Executor {
	t.Helper()
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.*"}, Raw: brokerlocal.TierDeny,
		MCP: brokerlocal.TierAllow, Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c})
	if err != nil {
		t.Fatal(err)
	}
	h.conMCP = rec.ID
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute),
		Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Outbound: h.out, Scanner: testScanner{},
		Credentials: h.state, Receipts: h.receipts, MCP: m, Streams: st})
	if err != nil {
		t.Fatal(err)
	}
	return exec
}

func (h *harness) mcpCall() (*brokerv1.McpCall, grant.Grant) {
	h.t.Helper()
	args := json.RawMessage(`{"q":"x"}`)
	ah, err := grant.JSONHash(args)
	if err != nil {
		h.t.Fatal(err)
	}
	tdh := sha256.Sum256([]byte("tool"))
	g := h.baseGrant(h.conMCP, "x", issueGet())
	g.Act = grant.Action{K: grant.ActionMCP, Srv: "srv", Tool: "search", Egress: "read", TDH: tdh[:], AH: ah}
	return &brokerv1.McpCall{Server: "srv", Tool: "search", Egress: "read", ToolDefinitionHash: tdh[:], Arguments: args}, g
}

func (h *harness) execMCP(exec *verify.Executor) verify.Result {
	c, g := h.mcpCall()
	return exec.Exec(h.ctx, &brokerv1.ExecRequest{ExecId: "m1", Grant: h.sign(h.gk, g), Action: &brokerv1.ExecRequest_Mcp{Mcp: c}}, nil)
}

// A multi-pointer account id is unambiguous.
func TestAccountIDJoinIsUnambiguous(t *testing.T) {
	a, ok1 := verify.AccountID([]byte(`{"t":"T:1","u":"U"}`), []string{"/t", "/u"}, false)
	b, ok2 := verify.AccountID([]byte(`{"t":"T","u":"1:U"}`), []string{"/t", "/u"}, false)
	if !ok1 || !ok2 || a == b {
		t.Fatalf("%q and %q", a, b)
	}
	if id, _ := verify.AccountID([]byte(`{"t":"T:1"}`), []string{"/t"}, false); id != "T:1" {
		t.Fatalf("a single value changed: %q", id)
	}
}
