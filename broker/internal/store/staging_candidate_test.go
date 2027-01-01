package store_test

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

func TestStagedFormConfigCommitsOnlyOnActivation(t *testing.T) {
	for _, finish := range []string{"activate", "drop"} {
		t.Run(finish, func(t *testing.T) {
			w := stagingWorld(t)
			b, n, sc := w.begin(t, "cse_config", con1)
			var before brokerlocal.ConnectionRecord
			if err := w.s.View(func(tx *store.Tx) error { var err error; before, _, err = tx.Record(con1); return err }); err != nil {
				t.Fatal(err)
			}
			candidate := before
			candidate.Config = map[string]string{"host": "new.example"}
			prepared := store.StageInputPreparation{Config: candidate.Config, Before: before, Candidate: candidate, Keys: []string{"host"}}
			if err := w.s.Update(func(tx *store.Tx) error {
				_, _, _, err := tx.PrepareStageInputConfig(b, n, "one", prepared)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := w.s.View(func(tx *store.Tx) error {
				live, _, err := tx.Record(con1)
				if err != nil {
					return err
				}
				if live.Config["host"] != "" {
					t.Fatal("prepare changed the live form")
				}
				private, err := tx.StageRecord(b, n)
				if err != nil || private.Config["host"] != "new.example" {
					t.Fatalf("candidate missing: %v", err)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			w.stage(t, b, n, sc)
			if finish == "activate" {
				w.activate(t, b, n, sc)
			} else if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(b, n); return err }); err != nil {
				t.Fatal(err)
			}
			if err := w.s.View(func(tx *store.Tx) error {
				r, _, err := tx.Record(con1)
				if (r.Config["host"] == "new.example") != (finish == "activate") {
					t.Fatalf("wrong config after %s: %v", finish, r.Config)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPreparedFormBindingAndFailurePartSurviveRestart(t *testing.T) {
	w := stagingWorld(t)
	b, n, _ := w.begin(t, "cse_config_restart", con1)
	var before brokerlocal.ConnectionRecord
	if err := w.s.View(func(tx *store.Tx) error { var err error; before, _, err = tx.Record(con1); return err }); err != nil {
		t.Fatal(err)
	}
	candidate := before
	candidate.Config = map[string]string{"host": "first.example"}
	prepared := store.StageInputPreparation{Config: candidate.Config, Before: before, Candidate: candidate, Keys: []string{"host"}}
	if err := w.s.Update(func(tx *store.Tx) error {
		_, _, _, err := tx.PrepareStageInputConfig(b, n, "one", prepared)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	changed := prepared
	changed.Config = map[string]string{"host": "another.example"}
	if err := s.Update(func(tx *store.Tx) error { _, _, _, err := tx.PrepareStageInputConfig(b, n, "one", changed); return err }); !errors.Is(err, store.ErrStageBindingMismatch) {
		t.Fatalf("same try changed form after restart: %v", err)
	}
	if err := s.View(func(tx *store.Tx) error {
		r, err := tx.StageRecord(b, n)
		if err == nil && r.Config["host"] != "first.example" {
			t.Fatal("refusal changed private candidate")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error {
		_, _, claimed, err := tx.ClaimStageInputConfig(b, n, "one", make([]byte, 32), changed.Config)
		if claimed {
			t.Fatal("unprepared form reached the service boundary")
		}
		return err
	}); !errors.Is(err, store.ErrStageBindingMismatch) {
		t.Fatalf("changed submission accepted: %v", err)
	}
	if err := s.Update(func(tx *store.Tx) error {
		_, _, _, err := tx.ClaimStageInputConfig(b, n, "one", make([]byte, 32), prepared.Config)
		if err != nil {
			return err
		}
		_, _, err = tx.FinishStageInputPart(b, n, "one", "credentials_rejected", "rejected", "sending", true)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error {
		_, receipt, left, err := tx.PrepareStageInputConfig(b, n, "one", prepared)
		if err == nil && (receipt.Part != "sending" || left != 4) {
			t.Fatalf("retry lost result: %+v, %d", receipt, left)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error {
		r, _, err := tx.Record(con1)
		if err != nil {
			return err
		}
		r.Config = maps.Clone(candidate.Config)
		return tx.PutRecord(r)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *store.Tx) error { _, err := tx.StageRecord(b, n); return err }); !errors.Is(err, store.ErrStageBindingMismatch) {
		t.Fatalf("live change was silently overwritten: %v", err)
	}
}
