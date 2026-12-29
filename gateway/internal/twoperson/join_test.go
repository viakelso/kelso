package twoperson_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Every way of joining by invite checks the two-person rule again at the accept: an admin invite made while the rule
// held nothing joins nobody as admin once it holds, and stays open.
func TestAdminInviteCheckedOnEveryJoin(t *testing.T) {
	e := newEnv(t)
	reg, err := e.teams.Invite(e.ctx, e.a, "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	link, err := e.teams.Invite(e.ctx, e.a, "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := e.teams.BeginInviteLink(e.ctx, e.wsp, link.Token, "Ivy", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.admin("ben")
	if _, err := e.teams.JoinAsNewAccount(e.ctx, e.wsp, reg.Token, core.AccountID(ids.New(ids.PrefixAccount)), "Ivy"); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("registration: %v", err)
	}
	if _, err := e.teams.JoinByInviteLink(e.ctx, e.wsp, ch, core.AccountID(ids.New(ids.PrefixAccount)), nil); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("provider link: %v", err)
	}
	if e.admins() != 2 {
		t.Fatalf("%d admins", e.admins())
	}
	for _, tok := range []string{reg.Token, link.Token} {
		if _, err := e.teams.Lookup(e.ctx, e.wsp, tok); err != nil {
			t.Fatalf("a refused join spent the invite: %v", err)
		}
	}
}
