package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
)

func TestEndingFencesUseAndKeepsItsFirstDeadlineAndPurpose(t *testing.T) {
	s, keys, dir := managed(t)
	if err := signIn(s, con1, generation(t, s), canary.New("ending")); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	first, err := s.BeginEnding(true, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if s.Available() {
		t.Fatal("an ending store is available")
	}
	for name, err := range map[string]error{
		"read":  s.View(func(*store.Tx) error { return nil }),
		"write": s.Update(func(*store.Tx) error { return nil }),
	} {
		if !errors.Is(err, store.ErrEnding) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.Credential(t.Context(), con1, "default"); !errors.Is(err, store.ErrEnding) {
		t.Fatalf("ordinary credential opened: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keys, Workspace: workspace, BrokerGroup: group, Managed: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	again, err := s.BeginEnding(false, now.Add(time.Hour), 7*24*time.Hour)
	if err != nil || again.Until != first.Until || !again.WorkspaceDeletion {
		t.Fatalf("restart changed deadline or purpose: %v", err)
	}
	if s.Available() {
		t.Fatal("reopened ending store is available")
	}
}

func TestNoBudgetAttemptCannotRestartAfterACrash(t *testing.T) {
	s, keys, dir := managed(t)
	if err := signIn(s, con1, generation(t, s), canary.New("one-attempt")); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	mark, err := s.BeginEnding(true, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !mark.Once || mark.Until != now.Add(10*time.Second).UnixMilli() {
		t.Fatal("none is not one short attempt")
	}
	if err := s.EndingAttempt(0, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.Open(t.Context(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keys, Workspace: workspace, BrokerGroup: group, Managed: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	mark, err = s.EndingState()
	if err != nil || !mark.Slots[0].Done || mark.Slots[0].State != "not_known" {
		t.Fatal("a lost single attempt became repeatable or successful")
	}
	if err := s.EndingAttempt(0, now); !errors.Is(err, store.ErrEnding) {
		t.Fatal("single attempt was repeated")
	}
}

func TestAnOrdinaryStoreTakesNoEndingOrder(t *testing.T) {
	s, _ := open(t)
	if _, err := s.BeginEnding(true, time.Now(), time.Hour); !errors.Is(err, store.ErrNoOrders) {
		t.Fatalf("ordinary store took ending order: %v", err)
	}
}
