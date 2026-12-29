package state_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// The account index of a connector whose fence takes config is scoped by instance (06 Account pin and the account
// index): user 1 of one self-managed host is not user 1 of another, so connections to two hosts both pin account
// "1", while a second connection to the same host is still refused with account_pinned_elsewhere.
func TestAccountIndexIsPerInstance(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	add := func(host string) brokerlocal.ConnectionRecord {
		t.Helper()
		rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
			Config: map[string]string{"host": host}, Ceiling: ptr(wide())})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	commit := func(con string, label string) error {
		secret := canary.New(label)
		e.prober.set(secret, "1")
		_, err := e.st.CommitCredential(ctx, state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
			Secret: []byte(secret), Source: state.SourceLocal})
		return err
	}
	a, b, a2 := add("git.example.org"), add("code.example.net"), add("git.example.org")
	if err := commit(a.ID, "inst-a"); err != nil {
		t.Fatal(err)
	}
	if err := commit(b.ID, "inst-b"); err != nil {
		t.Fatalf("the same account id on another host: %v", err)
	}
	var ce *state.ChangeError
	if err := commit(a2.ID, "inst-a2"); !errors.As(err, &ce) || ce.Code != brokerlocal.CodeAccountPinnedElsewhere || ce.Reason != a.ID {
		t.Fatalf("the same account on the same host: %v", err)
	}
	for _, r := range []brokerlocal.ConnectionRecord{a, b} {
		got, _, _ := e.st.Record(r.ID)
		if got.Account != "1" {
			t.Errorf("%s: account %q", r.ID, got.Account)
		}
	}
	// Deleting the holder on one host frees that host's account only.
	if err := e.st.LocalDeleteConnection(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := commit(a2.ID, "inst-a2-again"); err != nil {
		t.Fatalf("after the holder was deleted: %v", err)
	}
}

// Moving a connection to another instance re-keys its account pin: after a host edit the
// pin counts on the new host (a second connection there is refused, the old host is free), an edit onto a host where
// another connection holds the account is refused and changes nothing, an upgrade whose fence moves the host
// re-keys too, and deleting the connection leaves no entry under any host.
func TestAccountPinFollowsTheInstance(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	add := func(host string) brokerlocal.ConnectionRecord {
		t.Helper()
		rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
			Config: map[string]string{"host": host}, Ceiling: ptr(wide())})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	commit := func(con, label string) error {
		secret := canary.New(label)
		e.prober.set(secret, "1")
		_, err := e.st.CommitCredential(ctx, state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
			Secret: []byte(secret), Source: state.SourceLocal})
		return err
	}
	pinnedBy := func(err error) string {
		var ce *state.ChangeError
		if errors.As(err, &ce) && ce.Code == brokerlocal.CodeAccountPinnedElsewhere {
			return ce.Reason
		}
		return ""
	}
	a := add("a.example.org")
	if err := commit(a.ID, "move-a"); err != nil {
		t.Fatal(err)
	}
	// The operator moves a to host b: its pin moves with it.
	if _, err := e.st.LocalEditConnection(ctx, a.ID, state.LocalEdit{Config: map[string]string{"host": "b.example.org"}}); err != nil {
		t.Fatal(err)
	}
	onB := add("b.example.org")
	if err := commit(onB.ID, "move-onb"); pinnedBy(err) != a.ID {
		t.Fatalf("a second connection on the new host: %v", err)
	}
	onA := add("a.example.org")
	if err := commit(onA.ID, "move-ona"); err != nil {
		t.Fatalf("the old host still held the account: %v", err)
	}
	// Moving a back to host a, where onA now holds account 1, is refused and leaves a on host b.
	if _, err := e.st.LocalEditConnection(ctx, a.ID, state.LocalEdit{Config: map[string]string{"host": "a.example.org"}}); pinnedBy(err) != onA.ID {
		t.Fatalf("edit onto a held instance: %v", err)
	}
	if got, _, _ := e.st.Record(a.ID); got.Config["host"] != "b.example.org" || got.Account != "1" {
		t.Fatalf("a refused edit changed the record: %+v", got)
	}
	// Upgrading a to major 2 moves its API to api.b.example.org: another instance, so the pin follows.
	if _, err := e.st.LocalUpgradeConnection(ctx, a.ID, 2); err != nil {
		t.Fatal(err)
	}
	onB2 := add("b.example.org")
	if err := commit(onB2.ID, "move-onb2"); err != nil {
		t.Fatalf("host b after the upgrade: %v", err)
	}
	// Deleting a frees its instance, and no entry is left under any host it was on.
	if err := e.st.LocalDeleteConnection(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	up, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 2,
		Config: map[string]string{"host": "b.example.org"}, Ceiling: ptr(wide())})
	if err != nil {
		t.Fatal(err)
	}
	if err := commit(up.ID, "move-up"); err != nil {
		t.Fatalf("after delete: %v", err)
	}
}

// A connection whose major's manifest isn't loaded: a status-only edit needs no
// manifest and leaves its pin alone, and an upgrade to a loaded major drops its old index entries by connection id
// and pins the account on the new instance, where the uniqueness check applies.
func TestUnloadedMajorCanBeEditedAndUpgraded(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
		Config: map[string]string{"host": "c.example.org"}, Ceiling: ptr(wide())})
	if err != nil {
		t.Fatal(err)
	}
	// The record says major 7, which no loaded manifest has, and its pin sits under a key only major 7 could derive.
	rec.Major, rec.Account = 7, "1"
	if err := e.store.Update(func(tx *store.Tx) error {
		if err := tx.PutRecord(rec); err != nil {
			return err
		}
		return tx.IndexAccountAt("ghes", "v7.c.example.org", "1", rec.ID)
	}); err != nil {
		t.Fatal(err)
	}
	disabled := brokerlocal.StatusDisabled
	if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Status: &disabled}); err != nil {
		t.Fatalf("disable a connection of an unloaded major: %v", err)
	}
	if _, err := e.st.LocalUpgradeConnection(ctx, rec.ID, 1); err != nil {
		t.Fatalf("upgrade off an unloaded major: %v", err)
	}
	_ = e.store.Update(func(tx *store.Tx) error {
		if h := tx.AccountHoldersAt("ghes", "v7.c.example.org", "1"); len(h) != 0 {
			t.Errorf("the old entry survived the upgrade: %v", h)
		}
		if h := tx.AccountHoldersAt("ghes", "c.example.org", "1"); len(h) != 1 || h[0] != rec.ID {
			t.Errorf("not pinned on the new instance: %v", h)
		}
		return nil
	})
	other, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
		Config: map[string]string{"host": "c.example.org"}, Ceiling: ptr(wide())})
	if err != nil {
		t.Fatal(err)
	}
	secret := canary.New("unloaded-other")
	e.prober.set(secret, "1")
	var ce *state.ChangeError
	if _, err := e.st.CommitCredential(ctx, state.Commit{Connection: other.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte(secret), Source: state.SourceLocal}); !errors.As(err, &ce) || ce.Code != brokerlocal.CodeAccountPinnedElsewhere || ce.Reason != rec.ID {
		t.Fatalf("the upgraded pin doesn't count on its instance: %v", err)
	}
}
