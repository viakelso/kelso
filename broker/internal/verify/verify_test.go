package verify_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/tunnelwire"
)

func TestHappyPathScansAndSignsReceipt(t *testing.T) {
	h := newHarness(t)
	r := issueGet()
	g := h.baseGrant(h.con, "github.issue.get@1", r)
	res := h.execHTTP(h.sign(h.gk, g), r)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if h.out.count() != 1 {
		t.Fatalf("outbound calls %d", h.out.count())
	}
	frame, _ := json.Marshal(res.Frame)
	for _, f := range forms([]byte(h.secret)) {
		if bytes.Contains(res.Body, f) || bytes.Contains(frame, f) {
			t.Fatal("the credential came back")
		}
	}
	for _, hd := range res.Frame.GetHttp().GetHeaders() {
		if http.CanonicalHeaderKey(hd.GetName()) == "Set-Cookie" {
			t.Fatal("Set-Cookie passed")
		}
	}
	rc, err := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
	if err != nil {
		t.Fatal(err)
	}
	respd := sha256.Sum256(res.Body)
	if rc.Out != "ok" || !bytes.Equal(rc.Gid, g.Gid) || !bytes.Equal(rc.RH, g.Act.RH) || rc.St != 200 ||
		!bytes.Equal(rc.RespD, respd[:]) || rc.Scrub == 0 || rc.Acct != account || rc.Call != "call_1" {
		t.Fatalf("receipt %+v", rc)
	}
	if res.Frame.GetHttp().GetBodySize() != uint64(len(res.Body)) {
		t.Fatal("body size")
	}
	if seq, _, err := h.receipts.Verify(h.idPub); err != nil || seq != 1 {
		t.Fatalf("receipt log: %d %v", seq, err)
	}
	// A write on the read_write connection.
	w := commentCreate()
	wg := h.baseGrant(h.con, "github.issue.comment.create@1", w)
	wg.Cls.Eff = []grant.Effect{grant.EffectOutward}
	expectStatus(t, h.execHTTP(h.sign(h.gk, wg), w), brokerv1.ExecResult_OK, "")
	// Raw read under a raw prefix.
	raw := httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app"}
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "http.raw", raw)), raw), brokerv1.ExecResult_OK, "")
}

// refusalCase mutates the grant or request so that exactly one check fails.
type refusalCase struct {
	name   string
	con    func(h *harness) string
	op     string
	req    func() httpReq
	mutG   func(h *harness, g *grant.Grant)
	signer func(h *harness) []byte // optional: custom signing
	mutR   func(r *httpReq)
	code   string
}

func TestRefusals(t *testing.T) {
	con := func(h *harness) string { return h.con }
	ro := func(h *harness) string { return h.conRO }
	cases := []refusalCase{
		{name: "unknown kid", con: con, op: "github.issue.get@1", req: issueGet, signer: func(h *harness) []byte { return nil }, code: grant.RefusalUnknownKid},
		{name: "bad signature", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalGrantInvalid,
			signer: func(h *harness) []byte { return []byte("x") }},
		{name: "wrong audience", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalWrongAudience,
			mutG: func(_ *harness, g *grant.Grant) { g.Aud = "brk_bbbbbbbbbbbbbbbbbbbbbbbbbb" }},
		{name: "wrong workspace", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalWrongAudience,
			mutG: func(_ *harness, g *grant.Grant) { g.Wsp = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb" }},
		{name: "expired", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalGrantExpired,
			mutG: func(h *harness, g *grant.Grant) { g.Iat -= 120; g.Exp -= 120 }},
		{name: "before boot", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalGrantExpired,
			mutG: func(h *harness, g *grant.Grant) { g.Iat -= 61; g.Exp -= 61 }},
		{name: "future", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalGrantExpired,
			mutG: func(h *harness, g *grant.Grant) { g.Iat += 60; g.Exp += 60 }},
		{name: "connection unknown", con: func(*harness) string { return "con_zzzzzzzzzzzzzzzzzzzzzzzzzz" }, op: "github.issue.get@1", req: issueGet, code: grant.RefusalConnectionUnknown},
		{name: "op outside ceiling", con: con, op: "slack.message.post@1", req: issueGet, code: grant.RefusalCeilingDenied},
		{name: "write on read connection", con: ro, op: "github.issue.comment.create@1", req: commentCreate, code: grant.RefusalCeilingDenied},
		{name: "root principal", con: ro, op: "github.issue.get@1", req: issueGet, code: grant.RefusalCeilingDenied,
			mutG: func(_ *harness, g *grant.Grant) { g.Chain.Root = usrB }},
		{name: "raw on deny tier", con: ro, op: "http.raw", req: issueGet, code: grant.RefusalCeilingDenied},
		{name: "body changed", con: con, op: "github.issue.comment.create@1", req: commentCreate, code: grant.RefusalRequestMismatch,
			mutG: func(_ *harness, g *grant.Grant) { g.Cls.Eff = []grant.Effect{grant.EffectOutward} },
			mutR: func(r *httpReq) { r.body = []byte(`{"body":"other"}`) }},
		{name: "url changed", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalRequestMismatch,
			mutR: func(r *httpReq) { r.url = "https://api.github.com/repos/acme/app/issues/2" }},
		{name: "header added", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalRequestMismatch,
			mutR: func(r *httpReq) { r.header = http.Header{"Accept": {"application/json"}, "X-Extra": {"1"}} }},
		{name: "authorization header", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalRequestMismatch,
			mutR: func(r *httpReq) {
				r.header = http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer x"}}
			}},
		{name: "slot", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalRequestMismatch,
			mutR: func(r *httpReq) { r.slot = "oauth" }},
		{name: "app slot", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalRequestMismatch,
			mutG: func(_ *harness, g *grant.Grant) { g.Act.Slot = "app" }, mutR: func(r *httpReq) { r.slot = "app" }},
		{name: "route of another op", con: con, op: "github.repo.get@1", req: issueGet, code: grant.RefusalRouteMismatch},
		{name: "unknown op", con: con, op: "github.issue.get@9", req: issueGet, code: grant.RefusalRouteMismatch},
		{name: "write presented as read", con: con, op: "github.issue.comment.create@1", req: commentCreate, code: grant.RefusalRouteMismatch,
			mutG: func(_ *harness, g *grant.Grant) { g.Cls.Kind = "read" }},
		{name: "effects dropped", con: con, op: "github.issue.comment.create@1", req: commentCreate, code: grant.RefusalRouteMismatch},
		{name: "write route on read connection", con: ro, op: "github.issue.comment.create@1", req: commentCreate, code: grant.RefusalRouteMismatch,
			mutG: func(_ *harness, g *grant.Grant) { g.Cls.Kind = "read" }},
		{name: "raw outside prefixes", con: con, op: "http.raw", req: func() httpReq {
			return httpReq{method: http.MethodGet, url: "https://api.github.com/orgs/acme"}
		}, code: grant.RefusalRouteMismatch},
		{name: "raw _method override", con: con, op: "http.raw", req: func() httpReq {
			return httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app?_method=DELETE"}
		}, code: grant.RefusalRouteMismatch},
		{name: "raw compressed body", con: con, op: "http.raw", req: func() httpReq {
			return httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app",
				header: http.Header{"Content-Encoding": {"gzip"}}}
		}, code: grant.RefusalRouteMismatch},
		{name: "xfer without files in the ceiling", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalCeilingDenied,
			mutG: func(_ *harness, g *grant.Grant) { g.Act.Xfer = grant.XferBody }},
		{name: "evidence", con: con, op: "github.issue.get@1", req: issueGet, code: grant.RefusalEvidenceUnsupported,
			mutG: func(_ *harness, g *grant.Grant) { g.Appr = []cbor.RawMessage{{0xa0}} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			r := tc.req()
			g := h.baseGrant(tc.con(h), tc.op, r)
			if tc.mutG != nil {
				tc.mutG(h, &g)
			}
			signed := h.sign(h.gk, g)
			if tc.signer != nil {
				if s := tc.signer(h); s != nil {
					signed = s
				} else {
					signed = h.sign(h.rogue, g)
				}
			}
			if tc.mutR != nil {
				tc.mutR(&r)
			}
			res := h.execHTTP(signed, r)
			expectStatus(t, res, brokerv1.ExecResult_REFUSED, tc.code)
			if h.out.count() != 0 {
				t.Fatal("a refused request reached the outbound")
			}
			// Steps 1 and 2 get no receipt (the grant is not ours or not authentic), steps 3 and 4 are tallied;
			// later refusals get a receipt (within the refusal budget).
			hasReceipt := len(res.Frame.GetReceipt()) > 0
			early := tc.code == grant.RefusalUnknownKid || tc.code == grant.RefusalGrantInvalid ||
				tc.code == grant.RefusalWrongAudience || tc.code == grant.RefusalGrantExpired
			if hasReceipt == early {
				t.Fatalf("receipt present=%v for %s", hasReceipt, tc.code)
			}
			if hasReceipt {
				rc, err := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
				if err != nil || rc.Out != "refused" || rc.Ref != tc.code {
					t.Fatalf("receipt %+v %v", rc, err)
				}
			}
		})
	}
}

func TestReplayAndRate(t *testing.T) {
	h := newHarness(t)
	r := issueGet()
	signed := h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r))
	expectStatus(t, h.execHTTP(signed, r), brokerv1.ExecResult_OK, "")
	expectStatus(t, h.execHTTP(signed, r), brokerv1.ExecResult_REFUSED, grant.RefusalGrantReplayed)
	// A grant refused at a later step still consumes its id.
	g := h.baseGrant(h.con, "github.repo.get@1", r)
	s2 := h.sign(h.gk, g)
	expectStatus(t, h.execHTTP(s2, r), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
	expectStatus(t, h.execHTTP(s2, r), brokerv1.ExecResult_REFUSED, grant.RefusalGrantReplayed)
	if h.out.count() != 1 {
		t.Fatalf("outbound %d", h.out.count())
	}
	// Rate: narrow the connection to burst 1.
	rec, _, _ := h.state.Record(h.con)
	rec.Ceiling.Rate = brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 1}
	if o := h.state.Apply(h.ctx, &brokerv1.ChangeProposal{ChangeId: "n1", Kind: state.KindNarrow, ConnectionId: h.con, Object: mustMarshal(t, rec)}); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("narrow %v", o)
	}
	h.clock.Advance(time.Hour)
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), r), brokerv1.ExecResult_OK, "")
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), r), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := brokerlocal.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStoreUnavailable(t *testing.T) {
	h := newHarness(t)
	r := issueGet()
	signed := h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r))
	_ = h.st.Close()
	res := h.execHTTP(signed, r)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalStoreUnavailable)
	if h.out.count() != 0 {
		t.Fatal("outbound called")
	}
}

func TestResponseChecks(t *testing.T) {
	user := httpReq{method: http.MethodGet, url: "https://api.github.com/user"}
	answer := func(status int, h http.Header, body string, truncated bool) func(verify.Call, []byte) (*verify.Response, error) {
		return func(_ verify.Call, s []byte) (*verify.Response, error) {
			return &verify.Response{Status: status, Header: h, Body: []byte(body), Truncated: truncated, Injected: [][]byte{bytes.Clone(s)}}, nil
		}
	}
	cases := []struct {
		name   string
		ans    func(verify.Call, []byte) (*verify.Response, error)
		status brokerv1.ExecResult_Status
		code   string
	}{
		{"account matches", answer(200, http.Header{}, `{"id":1001,"login":"a"}`, false), brokerv1.ExecResult_OK, ""},
		{"account differs", answer(200, http.Header{}, `{"id":2002}`, false), brokerv1.ExecResult_REFUSED, grant.RefusalAccountMismatch},
		{"account missing", answer(200, http.Header{}, `{"login":"a"}`, false), brokerv1.ExecResult_REFUSED, grant.RefusalAccountMismatch},
		{"account on error status not checked", answer(404, http.Header{}, `{"message":"no"}`, false), brokerv1.ExecResult_OK, ""},
		{"too large", answer(200, http.Header{}, `{}`, true), brokerv1.ExecResult_REFUSED, grant.RefusalResponseTooLarge},
		{"compressed", answer(200, http.Header{"Content-Encoding": {"gzip"}}, "\x1f\x8b", false), brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError},
		{"fence", func(verify.Call, []byte) (*verify.Response, error) {
			return nil, &verify.OutboundError{Code: grant.RefusalFenceViolation}
		}, brokerv1.ExecResult_REFUSED, grant.RefusalFenceViolation},
		{"ssrf", func(verify.Call, []byte) (*verify.Response, error) {
			return nil, &verify.OutboundError{Code: grant.RefusalSSRFBlocked}
		}, brokerv1.ExecResult_REFUSED, grant.RefusalSSRFBlocked},
		{"fence after send", func(verify.Call, []byte) (*verify.Response, error) {
			return nil, &verify.OutboundError{Code: grant.RefusalFenceViolation, Sent: true}
		}, brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError},
		{"ssrf after send", func(verify.Call, []byte) (*verify.Response, error) {
			return nil, &verify.OutboundError{Code: grant.RefusalSSRFBlocked, Sent: true}
		}, brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError},
		{"read failed after send", func(verify.Call, []byte) (*verify.Response, error) {
			return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true, Err: errors.New("reset")}
		}, brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.out.answer = tc.ans
			res := h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.user.get@1", user)), user)
			expectStatus(t, res, tc.status, tc.code)
			if tc.status != brokerv1.ExecResult_OK && len(res.Body) != 0 {
				t.Fatal("a refused response carried a body")
			}
			if _, err := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub); err != nil {
				t.Fatal(err)
			}
		})
	}
	// A write that was sent and then lost: unknown outcome, never failed (the gateway must not retry it).
	h := newHarness(t)
	h.out.answer = func(verify.Call, []byte) (*verify.Response, error) {
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true, Err: context.DeadlineExceeded}
	}
	w := commentCreate()
	g := h.baseGrant(h.con, "github.issue.comment.create@1", w)
	g.Cls.Eff = []grant.Effect{grant.EffectOutward}
	res := h.execHTTP(h.sign(h.gk, g), w)
	expectStatus(t, res, brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError)
	rc, _ := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
	if rc.Out != "unknown" {
		t.Fatalf("receipt out %q", rc.Out)
	}
}

// A write whose response fails a step-12 check reached the service: its outcome is unknown, never REFUSED or
// FAILED (which tell the gateway nothing was executed). The refusal code names the failed check.
func TestStep12AfterAWriteIsUnknownOutcome(t *testing.T) {
	answer := func(h http.Header, body string, truncated bool) func(verify.Call, []byte) (*verify.Response, error) {
		return func(_ verify.Call, s []byte) (*verify.Response, error) {
			return &verify.Response{Status: 201, Header: h, Body: []byte(body), Truncated: truncated, Injected: [][]byte{bytes.Clone(s)}}, nil
		}
	}
	cases := []struct {
		name string
		ans  func(verify.Call, []byte) (*verify.Response, error)
		code string
	}{
		{"too large", answer(http.Header{}, `{}`, true), grant.RefusalResponseTooLarge},
		{"compressed", answer(http.Header{"Content-Encoding": {"gzip"}}, "\x1f\x8b", false), grant.RefusalUpstreamError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.out.answer = tc.ans
			w := commentCreate()
			g := h.baseGrant(h.con, "github.issue.comment.create@1", w)
			g.Cls.Eff = []grant.Effect{grant.EffectOutward}
			res := h.execHTTP(h.sign(h.gk, g), w)
			expectStatus(t, res, brokerv1.ExecResult_UNKNOWN_OUTCOME, tc.code)
			if len(res.Body) != 0 {
				t.Fatal("a body was returned")
			}
			rc, err := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
			if err != nil || rc.Out != "unknown" || rc.Ref != tc.code || rc.St != 201 {
				t.Fatalf("receipt %+v %v", rc, err)
			}
		})
	}
}

func (h *harness) credGrant(a grant.Action) grant.Grant {
	g := h.baseGrant(h.con, "x", issueGet())
	g.Act = a
	g.Cls = grant.Class{Kind: "write", Eff: []grant.Effect{}}
	return g
}

func (h *harness) execCred(g grant.Grant, a *brokerv1.CredentialAction) verify.Result {
	return h.exec.Exec(h.ctx, &brokerv1.ExecRequest{ExecId: "c1", Grant: h.sign(h.gk, g),
		Action: &brokerv1.ExecRequest_Credential{Credential: a}}, nil)
}

func TestCredentialActions(t *testing.T) {
	h := newHarness(t)
	newSecret := canary.GitHubPAT("rotated")
	h.prober.mu.Lock()
	h.prober.m[newSecret] = account
	h.prober.mu.Unlock()
	sealed, err := hpke.Seal(h.sealPub, workspace, h.brokerID, h.con, "default", h.destination(), []byte(newSecret))
	if err != nil {
		t.Fatal(err)
	}
	if o := h.state.Apply(h.ctx, &brokerv1.ChangeProposal{ChangeId: "chg_1", Kind: state.KindCredential, ConnectionId: h.con,
		Slot: "default", Sealed: sealed}); o != nil {
		t.Fatalf("proposal refused: %v", o)
	}
	// A grant whose action names another change: change_required, nothing consumed.
	res := h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "rotate", Slot: "default", Change: "chg_2"}),
		&brokerv1.CredentialAction{Op: "rotate", ChangeId: "chg_2"})
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalChangeRequired)
	// The request names a different change than the grant.
	res = h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "rotate", Slot: "default", Change: "chg_1"}),
		&brokerv1.CredentialAction{Op: "rotate", ChangeId: "chg_2"})
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalChangeRequired)
	res = h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "rotate", Slot: "default", Change: "chg_1"}),
		&brokerv1.CredentialAction{Op: "rotate", ChangeId: "chg_1"})
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if res.Frame.GetCredential().GetAccountId() != account {
		t.Fatalf("credential result %v", res.Frame.GetCredential())
	}
	if c, err := h.st.Credential(h.ctx, h.con, "default"); err != nil || string(c.SecretUnsent()) != newSecret {
		t.Fatal("rotated credential not stored")
	}
	// check
	expectStatus(t, h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "check"}), &brokerv1.CredentialAction{Op: "check"}),
		brokerv1.ExecResult_OK, "")
	// Local-only ops, and the app slot only through a held, sealed change.
	expectStatus(t, h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "delete"}), &brokerv1.CredentialAction{Op: "delete"}),
		brokerv1.ExecResult_REFUSED, grant.RefusalLocalOnly)
	expectStatus(t, h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "put", Slot: "app", Change: "chg_1"}),
		&brokerv1.CredentialAction{Op: "put", Slot: "app", ChangeId: "chg_1"}), brokerv1.ExecResult_REFUSED, grant.RefusalChangeRequired)
	expectStatus(t, h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "check", Slot: "app"}),
		&brokerv1.CredentialAction{Op: "check", Slot: "app"}), brokerv1.ExecResult_REFUSED, grant.RefusalLocalOnly)
	// oauth.complete: the state must hash to the grant's sh.
	sh := sha256.Sum256([]byte("brk.con.state"))
	expectStatus(t, h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "oauth.complete", Slot: "default", SH: sh[:]}),
		&brokerv1.CredentialAction{Op: "oauth.complete", OauthState: "brk.con.other", OauthCode: "c"}), brokerv1.ExecResult_REFUSED, grant.RefusalStateMismatch)
	// Op or slot differing between grant and request.
	expectStatus(t, h.execCred(h.credGrant(grant.Action{K: grant.ActionCredential, Op: "check"}), &brokerv1.CredentialAction{Op: "check", Slot: "oauth"}),
		brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch)
	// An http grant can't run a credential action.
	r := issueGet()
	res = h.exec.Exec(h.ctx, &brokerv1.ExecRequest{Grant: h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)),
		Action: &brokerv1.ExecRequest_Credential{Credential: &brokerv1.CredentialAction{Op: "check"}}}, nil)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch)
	if h.out.count() != 0 {
		t.Fatal("credential actions used the outbound")
	}
}

// refreshKeys starts without the new key and accepts it on the one refresh.
type refreshKeys struct {
	mu       sync.Mutex
	ks, next grant.Keyset
	asked    int
}

func (k *refreshKeys) Keyset() grant.Keyset {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.ks
}

func (k *refreshKeys) Refresh(_ context.Context, _ string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asked++
	k.ks = k.next
	return true
}

func TestUnknownKidRefreshesOnce(t *testing.T) {
	h := newHarness(t)
	signer, pub := newSigner(t, "gk_next")
	keys := &refreshKeys{ks: grant.Keyset{V: 1, Wsp: workspace, Seq: 1, Keys: []grant.KeysetKey{{Kid: "gk_other", Alg: grant.AlgEd25519, Pub: pub}}},
		next: grant.Keyset{V: 1, Wsp: workspace, Seq: 2, Keys: []grant.KeysetKey{{Kid: "gk_next", Alg: grant.AlgEd25519, Pub: pub}}}}
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute), Now: h.clock.Now,
		Keys: keys, State: h.state, Limiter: h.limiter, Outbound: h.out, Scanner: testScanner{}, Credentials: h.state, Receipts: h.receipts})
	if err != nil {
		t.Fatal(err)
	}
	r := issueGet()
	g := h.baseGrant(h.con, "github.issue.get@1", r)
	res := exec.Exec(h.ctx, &brokerv1.ExecRequest{Grant: h.sign(signer, g), Action: &brokerv1.ExecRequest_Http{Http: r.proto()}}, nil)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if keys.asked != 1 {
		t.Fatalf("refreshed %d times", keys.asked)
	}
	// Still unknown after the refresh: unknown_kid. Refreshes are rate-limited: at most one a second over all
	// kids and one a minute per kid.
	rogue := func() {
		res := exec.Exec(h.ctx, &brokerv1.ExecRequest{Grant: h.sign(h.rogue, h.baseGrant(h.con, "github.issue.get@1", r)), Action: &brokerv1.ExecRequest_Http{Http: r.proto()}}, nil)
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalUnknownKid)
	}
	rogue()
	if keys.asked != 1 {
		t.Fatalf("refreshed %d times within a second", keys.asked)
	}
	h.clock.Advance(2 * time.Second)
	rogue()
	if keys.asked != 2 {
		t.Fatalf("refreshed %d times", keys.asked)
	}
	for range 10 {
		h.clock.Advance(2 * time.Second)
		rogue()
	}
	if keys.asked != 2 {
		t.Fatalf("one kid refreshed %d times within a minute", keys.asked)
	}
}

func TestNewRefusesIncompleteConfig(t *testing.T) {
	if _, err := verify.New(verify.Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
	h := newHarness(t)
	other, _ := newSigner(t, "")
	rl, err := receipts.New(h.st, other, receipts.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: time.Now(), Keys: verify.StaticKeys{},
		State: h.state, Limiter: h.limiter, Outbound: h.out, Scanner: testScanner{}, Credentials: h.state, Receipts: rl}); err == nil {
		t.Fatal("a receipt signer of another broker was accepted")
	}
}

func TestAccountID(t *testing.T) {
	cases := []struct {
		doc   string
		ptrs  []string
		lower bool
		want  string
		ok    bool
	}{
		{`{"id":1001}`, []string{"/id"}, false, "1001", true},
		{`{"id":12345678901234567890}`, []string{"/id"}, false, "12345678901234567890", true},
		{`{"team_id":"T1","user_id":"U2"}`, []string{"/team_id", "/user_id"}, false, "T1:U2", true},
		{`{"emailAddress":"A@Example.org"}`, []string{"/emailAddress"}, true, "a@example.org", true},
		{`{"a":{"b/c":[{"~d":"x"}]}}`, []string{"/a/b~1c/0/~0d"}, false, "x", true},
		{`{"id":true}`, []string{"/id"}, false, "", false},
		{`{"id":""}`, []string{"/id"}, false, "", false},
		{`{"id":null}`, []string{"/id"}, false, "", false},
		{`{"id":1} {"id":2}`, []string{"/id"}, false, "", false},
		{`[1,2]`, []string{"/01"}, false, "", false},
		{`not json`, []string{"/id"}, false, "", false},
		{`{"id":1}`, []string{"id"}, false, "", false},
		{`{"id":1}`, nil, false, "", false},
	}
	for _, tc := range cases {
		got, ok := verify.AccountID([]byte(tc.doc), tc.ptrs, tc.lower)
		if got != tc.want || ok != tc.ok {
			t.Errorf("AccountID(%s, %v) = %q %v, want %q %v", tc.doc, tc.ptrs, got, ok, tc.want, tc.ok)
		}
	}
}

// With the gateway's clock ahead, a grant issued before boot in the gateway's time is refused: the broker accepted
// it before a restart, and the replay cache is in memory. Boot is one minute ago in the harness.
func TestBootFloorFollowsTheGatewayClock(t *testing.T) {
	h := newHarness(t)
	con := h.con
	r := httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app/issues/1"}
	at := func(offset time.Duration) []byte {
		g := h.baseGrant(con, "github.issue.get@1", r)
		iat := uint64(h.clock.Now().Add(offset).Unix())
		g.Iat, g.Exp = iat, iat+60
		return h.sign(h.gk, g)
	}
	// 50 s before now is 10 s after boot: fine while the clocks agree.
	expectStatus(t, h.execHTTP(at(-50*time.Second), r), brokerv1.ExecResult_OK, "")
	// The gateway runs 20 s ahead: a grant it issued 10 s after boot, in its time, predates boot in ours.
	h.exec.SetGatewayClockAhead(20 * time.Second)
	expectStatus(t, h.execHTTP(at(-50*time.Second), r), brokerv1.ExecResult_REFUSED, grant.RefusalGrantExpired)
	expectStatus(t, h.execHTTP(at(-30*time.Second), r), brokerv1.ExecResult_OK, "")
	// A smaller offset later doesn't lower the floor; a huge one is bounded by the skew allowance.
	h.exec.SetGatewayClockAhead(time.Second)
	expectStatus(t, h.execHTTP(at(-50*time.Second), r), brokerv1.ExecResult_REFUSED, grant.RefusalGrantExpired)
	h.exec.SetGatewayClockAhead(time.Hour)
	expectStatus(t, h.execHTTP(at(-25*time.Second), r), brokerv1.ExecResult_OK, "")
}

// The host's clock was 40 days ahead when the broker started, and was put right while it ran. The broker takes calls at once, and
// still none from before it started: its replay cache is in memory.
func TestTheStartFollowsAClockThatIsPutRight(t *testing.T) {
	h := newHarness(t)
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(40 * 24 * time.Hour),
		Uptime: func() time.Duration { return time.Minute }, Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter,
		Outbound: h.out, Scanner: testScanner{}, Credentials: h.state, Receipts: h.receipts})
	if err != nil {
		t.Fatal(err)
	}
	r := issueGet()
	for _, c := range []struct {
		ago     time.Duration
		status  brokerv1.ExecResult_Status
		refusal string
	}{{50 * time.Second, brokerv1.ExecResult_OK, ""}, {70 * time.Second, brokerv1.ExecResult_REFUSED, grant.RefusalGrantExpired}} {
		g := h.baseGrant(h.con, "github.issue.get@1", r)
		g.Iat = uint64(h.clock.Now().Add(-c.ago).Unix())
		g.Exp = g.Iat + 60
		res := exec.Exec(h.ctx, &brokerv1.ExecRequest{Grant: h.sign(h.gk, g), Action: &brokerv1.ExecRequest_Http{Http: r.proto()}}, nil)
		expectStatus(t, res, c.status, c.refusal)
	}
}

// The request sizes of an execution are the ones the gateway announced (SetRequestLimits).
func TestRequestSizesAreTheGateways(t *testing.T) {
	h := newHarness(t)
	run := func(body, header int) verify.Result {
		r := commentCreate()
		r.body = bytes.Repeat([]byte("a"), body)
		r.header.Set("X-Pad", strings.Repeat("v", header))
		g := h.baseGrant(h.con, "github.issue.comment.create@1", r)
		g.Cls.Eff = []grant.Effect{grant.EffectOutward}
		return h.execHTTP(h.sign(h.gk, g), r)
	}
	const body, header = tunnelwire.MinMaxRequest, 6 << 10
	h.exec.SetRequestLimits(tunnelwire.MinMaxRequest, tunnelwire.MinMaxHeaders)
	expectStatus(t, run(body, 10), brokerv1.ExecResult_OK, "")
	expectStatus(t, run(body+1, 10), brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch)
	expectStatus(t, run(10, header), brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch)
	h.exec.SetRequestLimits(tunnelwire.DefaultMaxRequest, tunnelwire.DefaultMaxHeaders)
	expectStatus(t, run(body+1, header), brokerv1.ExecResult_OK, "")
}
