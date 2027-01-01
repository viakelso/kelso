package removal_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/clock"
)

// service is where the drafts lie. It notes what the keeper asks of it, and does it.
type service struct {
	w              *world
	renewed, ended []string
}

func (s *service) Renew(_ context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error) {
	s.renewed = append(s.renewed, rn.Item)
	return pipeline.RenewResult{Executed: true}, nil
}

func (s *service) End(ctx context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error) {
	s.ended = append(s.ended, rn.Item)
	return pipeline.RenewResult{Executed: true}, s.w.st.WithWorkspace(ctx, rn.Principal.Workspace, func(q *store.Queries) error {
		_, err := q.KeptDelete(ctx, store.KeptDeleteParams{WorkspaceID: string(rn.Principal.Workspace), ConnectionID: string(rn.Connection), Op: rn.Op,
			Item: rn.Item, Match: json.RawMessage(`{}`)})
		return err
	})
}

type noLineage struct{}

func (noLineage) CheckLineage(context.Context, core.WorkspaceID, core.FamilyID, core.Descriptor) (core.Principal, error) {
	return core.Principal{}, errors.New("nobody")
}

// The keeper works on its own, beside the job that deletes. With the real live check it ends no draft while the deletion can
// be taken back, or isn't recorded as final, whatever its gateway's clock says, and moves the others on: also when somebody had
// removed a draft's connection before and its ending waited. That ending isn't forgotten. It goes on after a restore, and once
// the deletion is final all are ended.
func TestTheKeeperGoesByTheRecordedFinalMark(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	clk := clock.NewFake(time.Now().Add(30 * 24 * time.Hour)) // far beyond the grace period
	live, err := managed.NewStandings(ctx, w.st, w.idn, w.home, clk)
	w.must(err)
	sv := &service{w: w}
	k, err := keeper.New(keeper.Config{Items: keeper.Store{Tx: w.st.WithWorkspace}, Renewer: sv, Lineage: noLineage{}, Clock: clk,
		InUse: live.InUse, MayEnd: live.MayEnd, MayKeep: live.MayKeep})
	w.must(err)
	w.cfg.Drafts = k.EndAll
	sweep := func(when string, wsp core.WorkspaceID, renewed, ended []string) {
		t.Helper()
		sv.renewed, sv.ended = nil, nil
		clk.Advance(2 * time.Hour) // every item is due again
		if _, err := k.Sweep(ctx, wsp); err != nil {
			t.Errorf("%s: %v", when, err)
		}
		if !slices.Equal(sv.renewed, renewed) || !slices.Equal(sv.ended, ended) {
			t.Errorf("%s: renewed %v, ended %v; want %v and %v", when, sv.renewed, sv.ended, renewed, ended)
		}
	}
	// begun has a draft with a working connection and one whose connection somebody removed while the workspace was suspended.
	begun := func(handle string) core.WorkspaceID {
		wsp := w.workspace(handle)
		w.used(wsp)
		w.must(w.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			for con, item := range map[string]string{"con_active": "stays", "con_pending": "removed"} {
				acts := clk.Now().Add(100 * 24 * time.Hour)
				if err := (keeper.Store{}).Keep(ctx, q, store.KeptPutParams{WorkspaceID: string(wsp), ConnectionID: con, Op: "demo.draft.renew", Item: item,
					Input: json.RawMessage(`{}`), RenewAt: clk.Now(), ActsAt: &acts, CallID: "call_1", Chain: []string{"usr_a"}, Now: clk.Now()}); err != nil {
					return err
				}
			}
			if _, err := q.ConnectionEnd(ctx, clk.Now(), string(wsp), "con_pending"); err != nil {
				return err
			}
			return keeper.MarkEnding(ctx, q, wsp, []string{"con_pending"}, clk.Now())
		}))
		storetest.SetManaged(t, w.db, string(wsp), `suspended_by_app = true`)
		sweep("suspended", wsp, []string{"stays"}, nil)
		w.must(w.cfg.Audit.Finish(ctx, wsp))
		w.order(removal.Order{Workspace: wsp, By: "app_one", Kid: "k1"})
		sweep("during the grace period", wsp, []string{"stays"}, nil)
		return wsp
	}

	a := begun("alice")
	w.must(w.remover().Restore(ctx, a, "app_one", "k1"))
	sweep("restored, still suspended", a, []string{"stays"}, nil)
	storetest.SetManaged(t, w.db, string(a), `suspended_by_app = false`)
	sweep("restored and in use", a, []string{"stays"}, []string{"removed"})

	b := begun("bob")
	w.due(b, "rows")
	pin, away := filepath.Join(w.pins, string(b)+".pin"), filepath.Join(w.pins, "away")
	w.must(os.Rename(pin, away)) // its log can't be signed to the end, so the deletion can't be made final
	if _, err := w.remover().Round(ctx); !errors.Is(err, audit.ErrNotAdopted) {
		t.Fatalf("the round said %v", err)
	}
	sweep("not final after the grace period", b, []string{"stays"}, nil)
	w.must(os.Rename(away, pin))
	sv.ended = nil
	_, err = w.remover().Round(ctx)
	w.must(err)
	slices.Sort(sv.ended)
	if !slices.Equal(sv.ended, []string{"removed", "stays"}) {
		t.Errorf("final: ended %v", sv.ended)
	}
}
