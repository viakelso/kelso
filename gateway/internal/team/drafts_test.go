package team_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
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
				if lim != keeper.RequestLimits { // no reader: whoever can delete what is left is told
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

// A connection that was disabled before its owner left, and whose broker hasn't confirmed that, is stopped there at once:
// whoever disabled it didn't mean to wait for drafts.
func TestLeavingDoesNotHoldBackAnEarlierDisabling(t *testing.T) {
	var e *env
	var early, late core.ConnectionID
	var before []string
	e = newEnv(t, func(c *team.Config) {
		c.Drafts = draftsFunc(func([]core.ConnectionID, keeper.Limits) (core.KeptEnded, error) {
			for con := range e.hub.narrowed() {
				before = append(before, con)
			}
			return core.KeptEnded{Left: []core.KeptLeft{{Connection: early, Item: "Q1", Code: "timeout", Retrying: true},
				{Connection: late, Item: "Q2", Code: "timeout", Retrying: true}}}, nil
		})
	})
	admin, _ := e.member("ada", "admin")
	bob, _ := e.member("bob", "member")
	group, brk := e.broker()
	early, late = e.connection(group, brk, "personal", bob), e.connection(group, brk, "personal", bob)
	e.exec(`UPDATE connections SET status = 'disabled', stops = 1 WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(early))
	left, err := e.svc.RemoveUser(stepped(), e.as(admin), bob)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, []string{string(early)}) || !slices.Equal(left.Told, []core.ConnectionID{early}) {
		t.Fatalf("told before the drafts: %v; in all: %v", before, left.Told)
	}
}

// One of the brokers is connected and never answers. The answer doesn't wait for it for long, however many connections it
// holds, and the others are told.
func TestLeavingWithASilentBroker(t *testing.T) {
	e := newEnv(t, func(c *team.Config) {
		c.Drafts = draftsFunc(func([]core.ConnectionID, keeper.Limits) (core.KeptEnded, error) { return core.KeptEnded{Ended: 1}, nil })
	})
	admin, _ := e.member("ada", "admin")
	bob, _ := e.member("bob", "member")
	group, brk := e.broker()
	silentGroup, silent := e.broker()
	e.hub.silent = silent
	for range 6 {
		e.connection(silentGroup, silent, "personal", bob)
	}
	con := e.connection(group, brk, "personal", bob)
	start := time.Now()
	left, err := e.svc.RemoveUser(stepped(), e.as(admin), bob)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > keeper.FollowUpTime || !slices.Equal(left.Told, []core.ConnectionID{con}) || left.Drafts.Ended != 1 || e.status(bob) != core.UserLeft {
		t.Fatalf("after %s: told %v, drafts %+v", took, left.Told, left.Drafts)
	}
}

// For a managing app the credentials are ordered destroyed in the transaction that removes the user. Without the order they stay, and
// whoever a person removes has nothing ordered: their broker's host destroys it.
func TestRemovalForAnAppOrdersTheDestruction(t *testing.T) {
	var ordered []string
	var full error
	e := newEnv(t, func(c *team.Config) {
		c.Destroy = func(_ context.Context, _ *store.Queries, _ core.WorkspaceID, cons []store.Connection) error {
			for _, c := range cons {
				ordered = append(ordered, c.ID)
			}
			return full
		}
	})
	by := core.ManagingCaller{App: "app_desk", Kid: "m1"}
	u, _, err := e.svc.AddExternal(stepped(), e.wsp, by, "u-1")
	if err != nil {
		t.Fatal(err)
	}
	group, brk := e.broker()
	con := e.connection(group, brk, "personal", u.ID)
	full = kelso.New(problem.Conflict, "full")
	if _, err := e.svc.RemoveExternal(stepped(), e.wsp, by, u); kelso.CodeOf(err) != problem.Conflict || e.connStatus(con) != "active" {
		t.Errorf("without a place for the order: %v, the connection is %s", err, e.connStatus(con))
	}
	full, ordered = nil, nil
	if got, err := e.svc.RemoveExternal(stepped(), e.wsp, by, u); err != nil || got.Removed == nil || !slices.Equal(ordered, []string{string(con)}) {
		t.Errorf("%+v %v, ordered %v", got, err, ordered)
	}
	admin, _ := e.member("ada", "admin")
	bob, _ := e.member("bob", "member")
	e.connection(group, brk, "personal", bob)
	ordered = nil
	if _, err := e.svc.RemoveUser(stepped(), e.as(admin), bob); err != nil || len(ordered) != 0 {
		t.Errorf("removed by a person: %v, ordered %v", err, ordered)
	}
}
