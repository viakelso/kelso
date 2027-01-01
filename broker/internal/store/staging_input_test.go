package store_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
)

func TestStagedInputCrashBoundariesRetainTheTryBudget(t *testing.T) {
	for _, boundary := range []string{"begin", "prepare", "claim", "sent failure", "unsent failure"} {
		t.Run(boundary, func(t *testing.T) {
			w := stagingWorld(t)
			b, gen, _ := w.begin(t, "cse_input_crash", con1)
			hash := bytes.Repeat([]byte{1}, 32)
			if boundary != "begin" {
				if err := w.s.Update(func(tx *store.Tx) error { _, _, _, err := tx.PrepareStageInput(b, gen, "first"); return err }); err != nil {
					t.Fatal(err)
				}
			}
			if boundary != "begin" && boundary != "prepare" {
				if err := w.s.Update(func(tx *store.Tx) error {
					_, _, claimed, err := tx.ClaimStageInput(b, gen, "first", hash)
					if err == nil && !claimed {
						t.Fatal("first claim lost")
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			if boundary == "sent failure" || boundary == "unsent failure" {
				if err := w.s.Update(func(tx *store.Tx) error {
					_, _, err := tx.FinishStageInput(b, gen, "first", "probe_failed", "unavailable", boundary == "sent failure")
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err := store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			if err := s.Update(func(tx *store.Tx) error {
				out, receipt, left, err := tx.PrepareStageInput(b, gen, "first")
				wantLeft := uint32(5)
				if boundary == "claim" || boundary == "sent failure" {
					wantLeft = 4
				}
				if err == nil && (out.Generation != gen || left != wantLeft || boundary == "claim" && receipt.Code != "submission_lost") {
					t.Fatalf("restart at %s: %+v %+v left=%d", boundary, out, receipt, left)
				}
				if err != nil {
					return err
				}
				if boundary == "claim" || boundary == "sent failure" || boundary == "unsent failure" {
					_, _, claimed, err := tx.ClaimStageInput(b, gen, "first", hash)
					if err == nil && claimed {
						t.Fatal("repeated try crossed the external boundary")
					}
					return err
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStagedInputRejectsChangedBindingAndCiphertextBeforeAnotherProbe(t *testing.T) {
	w := stagingWorld(t)
	b, gen, _ := w.begin(t, "cse_input_binding", con1)
	hash := bytes.Repeat([]byte{1}, 32)
	if err := w.s.Update(func(tx *store.Tx) error {
		if _, _, _, err := tx.PrepareStageInput(b, gen, "first"); err != nil {
			return err
		}
		_, _, _, err := tx.ClaimStageInput(b, gen, "first", hash)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []store.StageBinding{func() store.StageBinding { other := b; other.Owner = "usr_other"; return other }(), func() store.StageBinding { other := b; other.Connection = con2; return other }()} {
		if err := w.s.Update(func(tx *store.Tx) error { _, _, _, err := tx.PrepareStageInput(changed, gen, "next"); return err }); !errors.Is(err, store.ErrStageBindingMismatch) {
			t.Fatalf("changed binding: %v", err)
		}
	}
	hash[0] ^= 1
	if err := w.s.Update(func(tx *store.Tx) error { _, _, _, err := tx.ClaimStageInput(b, gen, "first", hash); return err }); !errors.Is(err, store.ErrStageBindingMismatch) {
		t.Fatalf("changed ciphertext: %v", err)
	}
}

func TestStagedInputFifthUncertainSendEndsTheAttempt(t *testing.T) {
	w := stagingWorld(t)
	b, gen, _ := w.begin(t, "cse_input_fifth", con1)
	for i := 0; i < 5; i++ {
		id := fmt.Sprint(i)
		if err := w.s.Update(func(tx *store.Tx) error {
			if _, _, _, err := tx.PrepareStageInput(b, gen, id); err != nil {
				return err
			}
			_, _, claimed, err := tx.ClaimStageInput(b, gen, id, bytes.Repeat([]byte{1}, 32))
			if err == nil && !claimed {
				t.Fatal("try not claimed")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.s.Update(func(tx *store.Tx) error {
		out, _, left, err := tx.PrepareStageInput(b, gen, "4")
		if err == nil && (out.Status != "failed" || out.Code != "tries_exhausted" || left != 0) {
			t.Fatalf("fifth uncertain send: %+v left=%d", out, left)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
