package opruntime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/tlog"
)

// seal signs r as a broker does for a gateway that reads version 4: the receipt, and the opening it sends beside it.
func seal(t *testing.T, s signer, r grant.Receipt) ([]byte, *brokerv1.ReceiptOpening) {
	t.Helper()
	salt := make([]byte, grant.ReceiptSaltSize)
	_, _ = rand.Read(salt)
	r, o, err := r.Seal(salt)
	if err != nil {
		t.Fatal(err)
	}
	b, err := grant.SignReceipt(context.Background(), s, r)
	if err != nil {
		t.Fatal(err)
	}
	return b, &brokerv1.ReceiptOpening{Salt: o.Salt, Rh: o.RH, Respd: o.RespD, Acct: o.Acct, Hosts: o.Hosts}
}

// answerV4 is the receipt of version 4 for the grant req carries, with its opening.
func answerV4(t *testing.T, gpub ed25519.PublicKey, bpriv ed25519.PrivateKey, req core.ExecRequest, mutate func(*grant.Receipt)) ([]byte, *brokerv1.ReceiptOpening) {
	t.Helper()
	g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
		Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: gpub}}})
	if err != nil {
		t.Fatal(err)
	}
	rh := g.Act.RH
	if len(rh) == 0 {
		rh = make([]byte, 32) // an MCP call names its arguments' hash
	}
	r := grant.Receipt{V: grant.ReceiptV2, Brk: g.Aud, Gid: g.Gid, Call: g.Call, RH: rh, St: 200, Out: "ok", RespD: make([]byte, 32),
		T0: 1, T1: 1, Op: "x.get@1", Con: g.Con, Consumer: g.Act.Consumer}
	if mutate != nil {
		mutate(&r)
	}
	return seal(t, signer{g.Aud, bpriv}, r)
}

// A receipt with a commitment is checked through its opening, which the run keeps for the entry. One without its opening, or
// with another one, is reported, and nothing is kept that doesn't open it.
func TestReceiptIsCheckedThroughItsOpening(t *testing.T) {
	for name, tc := range map[string]struct {
		receipt   func(*grant.Receipt)
		opening   func(*brokerv1.ReceiptOpening) *brokerv1.ReceiptOpening
		bad, kept bool
	}{
		"valid":               {kept: true},
		"of another call":     {receipt: func(r *grant.Receipt) { r.Call = "call_2" }, bad: true, kept: true},
		"of another action":   {receipt: func(r *grant.Receipt) { r.RH = make([]byte, 32) }, bad: true, kept: true},
		"without its opening": {opening: func(*brokerv1.ReceiptOpening) *brokerv1.ReceiptOpening { return nil }, bad: true},
		"another answer": {opening: func(o *brokerv1.ReceiptOpening) *brokerv1.ReceiptOpening {
			o.Respd = slices.Repeat([]byte{1}, 32)
			return o
		}, bad: true},
		"a short salt": {opening: func(o *brokerv1.ReceiptOpening) *brokerv1.ReceiptOpening {
			o.Salt = o.Salt[:8]
			return o
		}, bad: true},
		"hosts, though no file step": {opening: func(o *brokerv1.ReceiptOpening) *brokerv1.ReceiptOpening {
			o.Hosts = []string{"api.example"}
			return o
		}, bad: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			answer := e.receiptFor(nil)
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				res, err := answer(req)
				if err != nil {
					return res, err
				}
				b, o := answerV4(t, e.gpub, e.bpriv, req, tc.receipt)
				if tc.opening != nil {
					o = tc.opening(o)
				}
				res.Result.Receipt, res.Result.ReceiptOpening = b, o
				return res, nil
			}
			res, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
			if err != nil || len(res.Receipts) != 1 {
				t.Fatalf("%+v %v", res, err)
			}
			if got := len(e.bad) > 0; got != tc.bad {
				t.Errorf("receipt errors %v, want bad=%v", e.bad, tc.bad)
			}
			if got := len(res.Openings) == 1 && res.Openings[0].Receipt == hex.EncodeToString(res.Receipts[0]); got != tc.kept {
				t.Errorf("openings %+v, want kept=%v", res.Openings, tc.kept)
			}
		})
	}
}

// The opening of every receipt is kept, whatever the grant was for: one that a path forgot could never be compared with the
// broker's log again. The entry also says for whom the grants were signed.
func TestEveryOpeningIsKept(t *testing.T) {
	was, wasReader := principal, reader
	t.Cleanup(func() { principal, reader = was, wasReader })
	const app = "app_01"
	principal.App, reader.App = app, app
	_, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	sent := map[string]bool{} // by the hash of each receipt the broker sent: whether its opening was kept
	answered := func(t *testing.T, gpub ed25519.PublicKey, f func(core.ExecRequest) (core.ExecResult, error)) func(core.ExecRequest) (core.ExecResult, error) {
		return func(req core.ExecRequest) (core.ExecResult, error) {
			res, err := f(req)
			if err == nil {
				res.Result.Receipt, res.Result.ReceiptOpening = answerV4(t, gpub, bpriv, req, nil)
				h := sha256.Sum256(res.Result.Receipt)
				sent[hex.EncodeToString(h[:])] = false
			}
			return res, err
		}
	}
	kept := func(t *testing.T, where, consumer string, openings []tlog.Opening) {
		if len(openings) == 0 {
			return
		}
		if consumer != app {
			t.Errorf("%s is for %q", where, consumer)
		}
		for _, o := range openings {
			sent[o.Receipt] = true
		}
	}
	entries := func(t *testing.T, a *auditSink) {
		for _, en := range a.all() {
			o, _ := en.Fields[tlog.MemberOpenings].([]tlog.Opening)
			c, _ := en.Fields["consumer"].(string)
			kept(t, en.Event, c, o)
		}
	}
	for name, run := range map[string]struct {
		receipts int
		run      func(t *testing.T)
	}{
		"a declared read": {1, func(t *testing.T) {
			e := newReadEnv(t, readOpts{probe: &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}", where: "describe"}})
			e.router.Consumers, e.router.Func = grant.ConsumerProtocol, answered(t, e.gpub, e.router.Func)
			def, op := e.resolve(t, reader)
			if _, _, err := e.rt.Describe(t.Context(), reader, def, op, json.RawMessage(mergeIn)); err != nil {
				t.Fatal(err)
			}
			entries(t, e.audit)
		}},
		"a mail write with a read": {2, func(t *testing.T) {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			e.router.Consumers, e.router.Func = grant.ConsumerProtocol, answered(t, e.gpub, e.router.Func)
			res, _ := e.runApproved(t, "mail.message.trash", `{"id":"INBOX/9/4"}`) // the server says the message is gone
			kept(t, "the call", res.Consumer, res.Openings)
			entries(t, e.audit)
		}},
		"a download": {2, func(t *testing.T) {
			e := newDLEnv(t, dlOpts{})
			e.router.Consumers, e.router.Func = grant.ConsumerProtocol, answered(t, e.gpub, e.router.Func)
			e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
				st := okStream(req, e.streams.body, -1)
				st.end.Receipt, st.end.ReceiptOpening = answerV4(t, e.gpub, bpriv, req, func(r *grant.Receipt) { r.V, r.Hosts = grant.ReceiptV3, []string{"files.demo.example"} })
				h := sha256.Sum256(st.end.Receipt)
				sent[hex.EncodeToString(h[:])] = false
				return st, nil
			}
			if _, err := e.call(t, t.Context(), dlInput("inline"), ""); err != nil {
				t.Fatal(err)
			}
			kept(t, "the call", e.last.Consumer, e.last.Openings)
			entries(t, e.audit)
		}},
		"an MCP tool": {1, func(t *testing.T) {
			e := newEnv(t)
			e.router.Consumers = grant.ConsumerProtocol
			e.router.Func = answered(t, e.gpub, func(req core.ExecRequest) (core.ExecResult, error) {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
					Mcp: &brokerv1.McpResult{Result: []byte(`{"content":[]}`)}}}, nil
			})
			res, err := e.rt.Run(t.Context(), core.RunRequest{Call: "call_1", DH: [32]byte{1},
				Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}},
				Descriptor: core.Descriptor{Workspace: "wsp_t", Principal: principal, Tier: core.TierMCP,
					Connection: core.ConnectionRef{ID: "con_gh", Label: "gh", Connector: "github", Scope: "shared"},
					Op:         &core.OpRef{ID: "github.mcp.write", Version: 1, Kind: "write"},
					MCP:        &core.MCPRef{Server: "github", Tool: "create_issue", Class: "write"}},
				MCP: &core.MCPCall{Server: "github", Tool: "create_issue", Arguments: json.RawMessage(`{}`), TDH: make([]byte, 32), AH: make([]byte, 32)}})
			if err != nil {
				t.Fatal(err)
			}
			kept(t, "the call", res.Consumer, res.Openings)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			clear(sent)
			run.run(t)
			if len(sent) < run.receipts {
				t.Fatalf("%d receipts, want at least %d", len(sent), run.receipts)
			}
			for h, ok := range sent {
				if !ok {
					t.Errorf("the opening of receipt %s is in no entry", h)
				}
			}
		})
	}
}

// A refusal gives its grant back by a receipt of version 4 too, and only with the opening, which names the request.
func TestRefusalProofWithAnOpening(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate   func(*grant.Receipt)
		without  bool
		returned int
	}{
		"genuine":             {nil, false, 1},
		"another request":     {func(r *grant.Receipt) { r.RH = make([]byte, 32) }, false, 0},
		"without its opening": {nil, true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			refused := false
			answer := e.router.Func
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if refused || req.Exec.GetMail().GetVerb() != mailwire.VerbSubmit {
					return answer(req)
				}
				refused = true
				b, o := answerV4(t, e.gpub, e.bpriv, req, func(r *grant.Receipt) {
					r.Out, r.Ref, r.St = "refused", grant.RefusalEndpointUnreachable, 0
					if tc.mutate != nil {
						tc.mutate(r)
					}
				})
				if tc.without {
					o = nil
				}
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
					Refusal: grant.RefusalEndpointUnreachable, Receipt: b, ReceiptOpening: o}}, nil
			}
			_, _ = e.runApproved(t, "mail.message.send", sendInput)
			if !refused || e.approvals.returned != tc.returned {
				t.Fatalf("refused %v, %d grants given back, want %d (%v)", refused, e.approvals.returned, tc.returned, e.kept)
			}
		})
	}
}
