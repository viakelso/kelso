package authn_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// A member decides the approvals of their own personal connection (14 Approvals in a team: they go to the member,
// its owner), so a member's web session holds approvals:decide; which approvals it may decide is eligibility's
// (the approver spec, the personal connection's owner). The admin role only manages and holds no approvals:decide.
func TestMemberSessionMayDecide(t *testing.T) {
	scopes := func(role string) []string {
		var perms []string
		for _, p := range store.BuiltinRoles[role] {
			perms = append(perms, string(p))
		}
		return authn.ScopesFor(perms)
	}
	if s := scopes(store.RoleMember); !slices.Contains(s, core.ScopeApprovalsDecide) {
		t.Fatalf("a member's session scopes %v lack %s", s, core.ScopeApprovalsDecide)
	}
	if s := scopes(store.RoleAdmin); slices.Contains(s, core.ScopeApprovalsDecide) {
		t.Fatalf("an admin's session scopes %v hold %s without the approver role", s, core.ScopeApprovalsDecide)
	}
}

// approvals:read_all (35 Eligibility) is in a person's token ceiling only with approvals:decide: a person who
// decides nothing never lets an app read the approvals of others.
func TestReadAllOnlyForDeciders(t *testing.T) {
	for _, perms := range [][]string{nil, {string(store.PermConnectionsUse)}, {string(store.PermAppsManage), string(store.PermAuditRead)}} {
		if s := authn.TokenScopesFor(perms); slices.Contains(s, core.ScopeApprovalsReadAll) || slices.Contains(s, core.ScopeApprovalsDecide) {
			t.Errorf("%v: %v", perms, s)
		}
	}
	for _, perms := range [][]string{{string(store.PermApprovalsDecide)}, {string(store.PermConnectionPersonal)}} {
		if s := authn.TokenScopesFor(perms); !slices.Contains(s, core.ScopeApprovalsReadAll) {
			t.Errorf("%v: %v lacks %s", perms, s, core.ScopeApprovalsReadAll)
		}
	}
}
