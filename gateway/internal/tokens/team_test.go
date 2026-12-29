package tokens_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Through the team service: removing a role narrows the tokens already issued at their next use, and after DELETE
// /v1/admin/users/{id} the user's next request with any token fails.
func TestTeamChangesReachIssuedTokens(t *testing.T) {
	e := setup(t)
	ts, err := team.New(team.Config{Store: e.st, Audit: e.audit, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	owner := e.web(e.owner)
	both := e.addUser("both", store.RoleMember, store.RoleAuditor)
	k := tokenstest.NewEd25519()
	dev := e.login(both, k, "ops:read audit:read")
	if pr := e.mustVerify(dev.AccessToken, k); !slices.Contains(pr.Scopes, core.ScopeAuditRead) {
		t.Fatalf("the device holds %v", pr.Scopes)
	}
	other := e.addUser("other")
	ok := tokenstest.NewEd25519()
	odev := e.login(other, ok, "ops:read")
	if _, err := ts.RevokeRole(core.WithStepUp(e.ctx), owner, both, store.RoleAuditor); err != nil {
		t.Fatal(err)
	}
	if pr := e.mustVerify(dev.AccessToken, k); slices.Contains(pr.Scopes, core.ScopeAuditRead) || !slices.Contains(pr.Scopes, core.ScopeOpsRead) {
		t.Fatalf("after the auditor role went: %v", pr.Scopes)
	}
	if err := ts.Remove(core.WithStepUp(e.ctx), owner, both); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(dev.AccessToken, k, "/v1"); err == nil {
		t.Fatal("a removed user's token still works")
	}
	// Another user's tokens are untouched.
	if pr := e.mustVerify(odev.AccessToken, ok); pr.Root() != core.PrincipalID(other) {
		t.Fatalf("the other user's token: %v", pr.Root())
	}
}
