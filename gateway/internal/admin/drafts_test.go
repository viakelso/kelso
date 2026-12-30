package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// drafts stands in for the keeper: end answers for it.
type drafts struct {
	end  func(cons []core.ConnectionID) (core.KeptEnded, error)
	runs int
	lim  keeper.Limits
}

func (d *drafts) End(_ context.Context, _ core.WorkspaceID, cons []core.ConnectionID, lim keeper.Limits) (core.KeptEnded, error) {
	d.runs++
	d.lim = lim
	return d.end(cons)
}

// keep records a draft of con, as a call that made it does.
func (w *world) keep(con, item string, acts time.Time) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		return q.KeptPut(w.ctx, store.KeptPutParams{WorkspaceID: string(w.wsp), ConnectionID: con, Op: "slack.draft.renew", Item: item,
			Input: json.RawMessage(`{"channel":"C0KELSO0001"}`), RenewAt: acts.Add(-7 * 24 * time.Hour), ActsAt: &acts, CallID: "call_x",
			Chain: []string{string(w.owner)}, Now: time.Now()})
	})
}

func (w *world) remove(ref string) gen.Connection {
	w.t.Helper()
	res, err := w.admin.RemoveConnection(w.as(), gen.RemoveConnectionRequestObject{Connection: ref})
	if err != nil {
		w.t.Fatalf("removing: %v", err)
	}
	return gen.Connection(res.(gen.RemoveConnection200JSONResponse))
}

// Disabling can be undone: nothing is deleted, and the answer (and the connection's page before it) says how many drafts
// wait and when the first one posts.
func TestDisablingCountsTheDrafts(t *testing.T) {
	d := &drafts{}
	w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
	c := w.create("work", gen.ShortcutReadOnly, nil)
	if got := w.get("work").Drafts; got != nil {
		t.Fatalf("drafts of a connection without any: %+v", got)
	}
	first := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	w.keep(c.Id, "Q2", first.Add(time.Hour))
	w.keep(c.Id, "Q1", first)
	check := func(when string, got *gen.ConnectionDrafts) {
		t.Helper()
		if got == nil || got.Waiting != 2 || got.FirstPostsAt == nil || !got.FirstPostsAt.Equal(first) || got.Deleted != nil || got.Left != nil {
			t.Fatalf("%s: %+v", when, got)
		}
	}
	check("the page", w.get("work").Drafts)
	res, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	check("disabling", res.(gen.DisableConnection200JSONResponse).Drafts)
	if d.runs != 0 {
		t.Fatal("disabling deleted drafts")
	}
}

// Removing deletes the drafts while the broker still has the connection and the gateway already refuses its calls; the
// broker is told to disable it after.
func TestRemovingEndsTheDraftsFirst(t *testing.T) {
	var w *world
	d := &drafts{}
	w = newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
	c := w.create("work", gen.ShortcutReadOnly, nil)
	acts := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	d.end = func(cons []core.ConnectionID) (core.KeptEnded, error) {
		if !slices.Equal(cons, []core.ConnectionID{core.ConnectionID(c.Id)}) {
			t.Errorf("ended %v", cons)
		}
		if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusActive {
			t.Errorf("the broker's connection while the drafts are deleted: %s", got)
		}
		if got := w.get("work").Status; got != gen.ConnectionStatusDisabled {
			t.Errorf("the gateway's connection while the drafts are deleted: %s", got)
		}
		return core.KeptEnded{Ended: 2, Left: []core.KeptLeft{{Connection: core.ConnectionID(c.Id), Item: "Q1", Channel: "C0KELSO0001",
			ActsAt: acts, Code: "timeout"}}}, nil
	}
	v := w.remove("work")
	if v.Status != gen.ConnectionStatusRemoved || w.broker.records[c.Id].Status != brokerlocal.StatusDisabled {
		t.Fatalf("status %s, at the broker %s", v.Status, w.broker.records[c.Id].Status)
	}
	got := v.Drafts
	if got == nil || got.Deleted == nil || *got.Deleted != 2 || got.Waiting != 1 || got.Left == nil || len(*got.Left) != 1 {
		t.Fatalf("drafts %+v", got)
	}
	if l := (*got.Left)[0]; l.Id == nil || *l.Id != "Q1" || l.PostsAt == nil || !l.PostsAt.Equal(acts) || l.Code != "timeout" || l.Retrying {
		t.Fatalf("left %+v", l)
	}
	if d.lim != keeper.RequestLimits {
		t.Fatalf("limits %+v", d.lim)
	}
}

// Removing works whatever becomes of the drafts. While they are still tried, the broker keeps the connection, since its
// credential deletes them; it is told once the keeper is through (DisableEnded), and only once.
func TestRemovingWhileDraftsAreTried(t *testing.T) {
	for name, answer := range map[string]func(con core.ConnectionID) (core.KeptEnded, error){
		"left to retry": func(con core.ConnectionID) (core.KeptEnded, error) {
			return core.KeptEnded{Left: []core.KeptLeft{{Connection: con, Item: "Q1", Code: "timeout", Retrying: true}}}, nil
		},
		"an error": func(core.ConnectionID) (core.KeptEnded, error) { return core.KeptEnded{}, errors.New("no database") },
	} {
		t.Run(name, func(t *testing.T) {
			d := &drafts{end: func(cons []core.ConnectionID) (core.KeptEnded, error) { return answer(cons[0]) }}
			w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
			c := w.create("work", gen.ShortcutReadOnly, nil)
			w.keep(c.Id, "Q1", time.Now().Add(30*24*time.Hour))
			if v := w.remove("work"); v.Status != gen.ConnectionStatusRemoved {
				t.Fatalf("status %s", v.Status)
			}
			if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusActive {
				t.Fatalf("at the broker before the drafts are deleted: %s", got)
			}
			w.q(func(q *store.Queries) error {
				ending, err := q.KeptIsEnding(w.ctx, string(w.wsp), c.Id)
				if err == nil && !ending {
					err = errors.New("the draft isn't marked as one to delete")
				}
				return err
			})
			w.admin.DisableEnded(w.ctx, core.ConnectionID(c.Id))
			if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusDisabled {
				t.Fatalf("at the broker after: %s", got)
			}
			n := len(w.events())
			w.admin.DisableEnded(w.ctx, core.ConnectionID(c.Id))
			if len(w.events()) != n {
				t.Fatal("the broker was told twice")
			}
		})
	}
}

// DisableEnded never touches a connection that is in use.
func TestDisableEndedLeavesAnActiveConnection(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.admin.DisableEnded(w.ctx, core.ConnectionID(c.Id))
	if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusActive {
		t.Fatalf("at the broker: %s", got)
	}
}
