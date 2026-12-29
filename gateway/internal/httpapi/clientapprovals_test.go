package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// clientApprovals is a ClientApprovalService that builds one fixed statement and records the decisions it gets.
type clientApprovals struct {
	got     []string
	refused []string // "approval code: detail" of each refusal recorded through ClientRefused
}

func (c *clientApprovals) ClientRefused(_ context.Context, _ core.Principal, id core.ApprovalID, err error) {
	var ke *kelso.Error
	if errors.As(err, &ke) {
		c.refused = append(c.refused, string(id)+" "+string(ke.Code)+": "+ke.Detail)
	}
}

func (c *clientApprovals) ClientStatement(_ context.Context, _ core.Principal, id core.ApprovalID) (core.ClientStatement, error) {
	st := []byte("statement")
	return core.ClientStatement{Approval: id, Statement: st, Hash: sha256.Sum256(st), Broker: "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa",
		ExpiresAt: time.Date(2026, 12, 1, 12, 5, 0, 0, time.UTC)}, nil
}

func (c *clientApprovals) ClientDecide(_ context.Context, p core.Principal, id core.ApprovalID, jws string) (core.Approval, error) {
	if jws == "bad" {
		return core.Approval{}, kelso.New(problem.ClientDecisionInvalid, "signature")
	}
	c.got = append(c.got, jws)
	return core.Approval{ID: id, Workspace: p.Workspace, Status: core.ApprovalApproved}, nil
}

// The client-approval routes (35 Client approvals): the statement's bytes and hash in base64url, the decision
// passed through, the service's refusal as its problem, approvals:decide required, and client_approval_disabled
// without the port.
func TestClientApprovalRoutes(t *testing.T) {
	ca := &clientApprovals{}
	w := newWorld(t, func(c *httpapi.Config) { c.ClientApprovals = ca })
	p := w.principal()
	id := core.ApprovalID(ids.New(ids.PrefixApproval))
	base := "/v1/approvals/" + string(id)

	r := w.send(p, http.MethodPost, base+"/client-statement", nil)
	if r.code != http.StatusOK {
		t.Fatalf("statement: %d %s", r.code, r.body)
	}
	var st struct {
		Approval      string `json:"approval"`
		Statement     string `json:"statement"`
		StatementHash string `json:"statement_hash"`
		Broker        string `json:"broker"`
		ExpiresAt     string `json:"expires_at"`
	}
	r.json(&st)
	h := sha256.Sum256([]byte("statement"))
	if st.Approval != string(id) || st.Statement != base64.RawURLEncoding.EncodeToString([]byte("statement")) ||
		st.StatementHash != base64.RawURLEncoding.EncodeToString(h[:]) || st.ExpiresAt != "2026-12-01T12:05:00Z" {
		t.Fatalf("statement body %s", r.body)
	}

	if r := w.send(p, http.MethodPost, base+"/client-decision", map[string]string{"decision": "a.b.c"}); r.code != http.StatusOK ||
		len(ca.got) != 1 || ca.got[0] != "a.b.c" {
		t.Fatalf("decision: %d %s %v", r.code, r.body, ca.got)
	}
	if r := w.send(p, http.MethodPost, base+"/client-decision", map[string]string{"decision": "bad"}); r.code != http.StatusUnauthorized ||
		r.problem()["code"] != string(problem.ClientDecisionInvalid) {
		t.Fatalf("refused: %d %s", r.code, r.body)
	}
	// The decision body is closed (additionalProperties: false) and read exactly: a key it doesn't take, or one only
	// encoding/json would fold into decision, is refused before the service sees anything.
	for _, body := range []string{`{"decision":"a.b.c","amr":["passkey"]}`, `{"Decision":"a.b.c"}`,
		`{"decision":"a.b.c","DECISION":"x.y.z"}`, `{"ſecision":"a.b.c"}`, `{}`, `{"decision":""}`, `{"decision":null}`, `{"decision":"a.b.c","decision":"x.y.z"}`, `["a.b.c"]`} {
		if r := w.send(p, http.MethodPost, base+"/client-decision", json.RawMessage(body)); r.code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, r.code, r.body)
		}
	}
	if len(ca.got) != 1 {
		t.Fatalf("a refused body reached the service: %v", ca.got)
	}
	// Each refused body is the app's decision refused, recorded as one (approval.client_refused) with its reason, which
	// never quotes the body.
	if len(ca.refused) != 9 {
		t.Fatalf("refused bodies recorded: %v", ca.refused)
	}
	for _, got := range ca.refused {
		if !strings.HasPrefix(got, string(id)+" "+string(problem.InvalidInput)+": body: ") || strings.Contains(got, "ſ") ||
			strings.Contains(got, "DECISION") {
			t.Errorf("refusal recorded as %q", got)
		}
	}
	// A caller that doesn't authenticate gets the route's own refusal; nothing is recorded for an app.
	if r := w.do(http.MethodPost, base+"/client-decision", json.RawMessage(`{"decision":"a.b.c","amr":[]}`)); r.code != http.StatusUnauthorized ||
		len(ca.refused) != 9 {
		t.Fatalf("unauthenticated bad body: %d %s %v", r.code, r.body, ca.refused)
	}
	if r := w.send(w.principal(core.ScopeOpsWrite), http.MethodPost, base+"/client-statement", nil); r.code != http.StatusForbidden ||
		r.problem()["code"] != string(problem.InsufficientScope) {
		t.Fatalf("without approvals:decide: %d %s", r.code, r.body)
	}

	bare := newWorld(t)
	if r := bare.send(bare.principal(), http.MethodPost, base+"/client-statement", nil); r.code != http.StatusForbidden ||
		r.problem()["code"] != string(problem.ClientApprovalDisabled) {
		t.Fatalf("without the port: %d %s", r.code, r.body)
	}
}
