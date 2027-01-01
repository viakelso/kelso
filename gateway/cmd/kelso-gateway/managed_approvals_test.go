package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// The existing client-approval routes must resolve an asserted user's workspace, rather than the gateway's home.
func TestManagedClientApprovalRoutesUseTheirWorkspace(t *testing.T) {
	p, wsp, _ := assertingProduct(t)
	form := p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u1", "a1", map[string]any{"scope": "approvals:decide approvals:read"}))
	response := p.form(p.dpop, "/oauth2/token", form)
	response.is(t, "approval token", http.StatusOK, "")
	var token assertedToken
	if err := json.Unmarshal(response.body, &token); err != nil {
		t.Fatal(err)
	}
	principal := p.assertedPrincipal(wsp, token)
	if !principal.HasScope(core.ScopeApprovalsDecide) {
		t.Fatal("the assertion's approval scope is absent")
	}
	nonce, err := p.tokens.DPoPNonce(t.Context(), core.WorkspaceID(wsp))
	if err != nil {
		t.Fatal(err)
	}
	base := "/v1/approvals/" + ids.New(ids.PrefixApproval)
	send := func(suffix, body string) answer {
		path := gwOrigin + base + suffix
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token.Access)
		req.Header.Set("DPoP", p.dpop.proof(t, http.MethodPost, path, nonce, token.Access))
		return p.serve(req)
	}
	send("/client-statement", "").is(t, "statement in managed workspace", http.StatusNotFound, "not_found")
	send("/client-decision", `{"decision":"a.b.c"}`).is(t, "decision in managed workspace", http.StatusUnauthorized, "client_decision_invalid")
}
