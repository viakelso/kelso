package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
)

// heldCall is a 202 answer: the call waits for approval.
type heldCall struct {
	Status   string `json:"status"`
	Call     string `json:"call"`
	Approval struct {
		ID      string `json:"id"`
		Summary string `json:"summary"`
		WaitURL string `json:"wait_url"`
	} `json:"approval"`
}

// approvalStatement is what POST /v1/approvals/statements answers: the statement to sign with a passkey, or in the
// provider method the confirmation challenge a fresh sign-in there completes.
type approvalStatement struct {
	ChallengeID string          `json:"challenge_id"`
	Method      string          `json:"method"`
	PublicKey   json.RawMessage `json:"public_key"`
	Fields      map[string]any  `json:"fields"`
}

// approve decides an approval in the browser: the approver opens it, the gateway builds the approval statement the
// passkey signs (08 Approval statement), and the decision carries the assertion over it.
func (b *browser) approve(id, wantOp string) {
	b.t.Helper()
	var a struct {
		ID     string `json:"id"`
		Op     string `json:"op"`
		Status string `json:"status"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/approvals/{approval}",
		params: map[string]string{"approval": id}}).decode(b.t, &a)
	if (a.Op != wantOp && !strings.HasPrefix(a.Op, wantOp+"@")) || a.Status != "pending" {
		b.t.Fatalf("approval %s: op %s status %s, want %s pending", id, a.Op, a.Status, wantOp)
	}
	var st approvalStatement
	b.must(http.StatusOK, request{method: "POST", route: "/v1/approvals/statements",
		body: map[string]any{"approvals": []string{id}}}).decode(b.t, &st)
	if fj, _ := json.Marshal(st.Fields); !strings.Contains(string(fj), wantOp) {
		b.t.Fatalf("the statement's fields don't name %s: %s", wantOp, fj)
	}
	if b.idp != nil {
		b.approveUpstream(id, st)
		return
	}
	asr := b.assertFor(st.PublicKey)
	b.must(http.StatusOK, request{method: "POST", route: "/v1/approvals/{approval}/decision",
		params: map[string]string{"approval": id}, body: map[string]any{"verdict": "approve",
			"challenge_id": st.ChallengeID, "credential": asr.JSON(), "preview_opened": true, "preview_ms": 1500}})
}

// wait waits, as the agent, until the approval is terminal and returns it with the call result.
func (a *agent) wait(id string) map[string]any {
	a.w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res, err := a.c.WaitApproval(ctx, id, 5)
	if err != nil && !kelso.TerminalApprovalStatus("") {
		a.w.t.Logf("wait %s: %v", id, err)
	}
	var m map[string]any
	if res != nil {
		b, _ := json.Marshal(res)
		_ = json.Unmarshal(b, &m)
	}
	if m == nil {
		m = map[string]any{"error": errString(err)}
	}
	return m
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
