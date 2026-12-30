package team_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/team"
)

type draftsFunc func(cons []core.ConnectionID, lim keeper.Limits) (core.KeptEnded, error)

func (f draftsFunc) End(_ context.Context, _ core.WorkspaceID, cons []core.ConnectionID, lim keeper.Limits) (core.KeptEnded, error) {
	return f(cons, lim)
}

// A member's leaving deletes the drafts of their personal connections before the brokers disable them, and tells the
// managers what is left. A broker whose connection still has a draft to delete, or whose drafts nobody could read, isn't
// told: it would take the credential away. The member has left all the same.
func TestLeavingEndsTheDrafts(t *testing.T) {
	for name, failed := range map[string]error{"one is still tried": nil, "an error": errors.New("no database")} {
		t.Run(name, func(t *testing.T) {
			var e *env
			var done, tried, shared core.ConnectionID
			runs := 0
			end := draftsFunc(func(cons []core.ConnectionID, lim keeper.Limits) (core.KeptEnded, error) {
				runs++
				if !lim.Tell || lim.Time != keeper.RequestLimits.Time {
					t.Errorf("limits %+v", lim)
				}
				if len(cons) != 2 || !slices.Contains(cons, done) || !slices.Contains(cons, tried) {
					t.Errorf("ended %v", cons)
				}
				if n := len(e.hub.narrowed()); n != 0 {
					t.Errorf("%d brokers told before the drafts were deleted", n)
				}
				if e.connStatus(done) != "disabled" {
					t.Error("the gateway still serves the connection while its drafts are deleted")
				}
				return core.KeptEnded{Ended: 1, Left: []core.KeptLeft{{Connection: tried, Item: "Q1", Code: "timeout", Retrying: true}}}, failed
			})
			e = newEnv(t, func(c *team.Config) { c.Drafts = end })
			admin, _ := e.member("ada", "admin")
			bob, _ := e.member("bob", "member")
			group, brk := e.broker()
			done, tried = e.connection(group, brk, "personal", bob), e.connection(group, brk, "personal", bob)
			shared = e.connection(group, brk, "shared", "")
			left, err := e.svc.RemoveUser(stepped(), e.as(admin), bob)
			if err != nil {
				t.Fatal(err)
			}
			want := []core.ConnectionID{done}
			if failed != nil {
				want = nil
			}
			if runs != 1 || !slices.Equal(left.Told, want) || len(e.hub.narrowed()) != len(want) || e.connStatus(shared) != "active" {
				t.Fatalf("runs %d, told %v, want %v", runs, left.Told, want)
			}
			if e.status(bob) != core.UserLeft {
				t.Fatalf("status %s", e.status(bob))
			}
		})
	}
}
