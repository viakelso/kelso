package state_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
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

// Moving a connection to another instance re-keys its account pin: after a host edit that names the account the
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
	// The operator moves a to host b, where the same person has the same id.
	if _, err := e.st.LocalEditConnection(ctx, a.ID, state.LocalEdit{Config: map[string]string{"host": "b.example.org"}, Account: ptr("1")}); err != nil {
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
	if _, err := e.st.LocalEditConnection(ctx, a.ID, state.LocalEdit{Config: map[string]string{"host": "a.example.org"}, Account: ptr("1")}); pinnedBy(err) != onA.ID {
		t.Fatalf("edit onto a held instance: %v", err)
	}
	if got, _, _ := e.st.Record(a.ID); got.Config["host"] != "b.example.org" || got.Account != "1" {
		t.Fatalf("a refused edit changed the record: %+v", got)
	}
	// Upgrading a to major 2 moves its API to api.b.example.org: another instance.
	if _, err := e.st.LocalUpgradeConnection(ctx, a.ID, 2, ptr("1")); err != nil {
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

// Account 1 of one server can be another person on the next, so a connection doesn't take its pin to another server
// unless the operator says which account it is there: products would show that person as the one they knew.
func TestAccountStaysWithItsServer(t *testing.T) {
	ctx := context.Background()
	to := func(host string, account *string) func(*env, string) (brokerlocal.ConnectionRecord, error) {
		return func(e *env, id string) (brokerlocal.ConnectionRecord, error) {
			return e.st.LocalEditConnection(ctx, id, state.LocalEdit{Config: map[string]string{"host": host}, Account: account})
		}
	}
	upgrade := func(account *string) func(*env, string) (brokerlocal.ConnectionRecord, error) {
		return func(e *env, id string) (brokerlocal.ConnectionRecord, error) {
			return e.st.LocalUpgradeConnection(ctx, id, 2, account)
		}
	}
	for _, tc := range []struct {
		name, host string
		change     func(*env, string) (brokerlocal.ConnectionRecord, error)
		refused    []string // what the refusal names
		account    string
	}{
		{"another server", "a.example.org", to("b.example.org", nil), []string{`"1"`, "a.example.org", "b.example.org", "--account"}, "1"},
		{"another server, the account named", "a.example.org", to("b.example.org", ptr("7")), nil, "7"},
		{"another server, the pin removed", "a.example.org", to("b.example.org", ptr("")), nil, ""},
		{"the same server", "a.example.org", to("a.example.org", nil), nil, "1"},
		{"a major on another server", "a.example.org", upgrade(nil), []string{`"1"`, "a.example.org", "api.a.example.org", "--account"}, "1"},
		{"a major on another server, the pin removed", "a.example.org", upgrade(ptr("")), nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
				Config: map[string]string{"host": tc.host}, Ceiling: ptr(wide())})
			if err != nil {
				t.Fatal(err)
			}
			secret := canary.New("stays")
			e.prober.set(secret, "1")
			if _, err := e.st.CommitCredential(ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
				Secret: []byte(secret), Source: state.SourceLocal}); err != nil {
				t.Fatal(err)
			}
			before, _, _ := e.st.Record(rec.ID)
			_, err = tc.change(e, rec.ID)
			after, _, _ := e.st.Record(rec.ID)
			if tc.refused == nil {
				if err != nil || after.Account != tc.account {
					t.Fatalf("account %q, want %q: %v", after.Account, tc.account, err)
				}
				return
			}
			if state.Code(err) != brokerlocal.CodeInvalidObject || !reflect.DeepEqual(before, after) {
				t.Fatalf("not refused (%v), or changed: %+v", err, after)
			}
			for _, s := range tc.refused {
				if !strings.Contains(state.ReasonOf(err), s) {
					t.Errorf("the refusal doesn't name %s: %s", s, state.ReasonOf(err))
				}
			}
		})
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
	if _, err := e.st.LocalUpgradeConnection(ctx, rec.ID, 1, nil); err != nil {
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

// The operator moves the connection while a check waits for the service. Its answer is about the account of the old
// server, and the gateway would show that one with the new server.
func TestCheckOvertakenByAChange(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		edit state.LocalEdit
		want string
	}{
		{"another server", state.LocalEdit{Config: map[string]string{"host": "b.example.org"}, Account: ptr("")}, grant.RefusalRequestMismatch},
		{"another account", state.LocalEdit{Account: ptr("7")}, grant.RefusalRequestMismatch},
		{"the pin removed", state.LocalEdit{Account: ptr("")}, grant.RefusalRequestMismatch},
		{"disabled", state.LocalEdit{Status: ptr(brokerlocal.StatusDisabled)}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
				Config: map[string]string{"host": "a.example.org"}, Ceiling: ptr(wide())})
			if err != nil {
				t.Fatal(err)
			}
			secret := canary.New("overtaken")
			e.prober.set(secret, "1")
			if _, err := e.st.CommitCredential(ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
				Secret: []byte(secret), Source: state.SourceLocal}); err != nil {
				t.Fatal(err)
			}
			e.prober.during = func() {
				if _, err := e.st.LocalEditConnection(ctx, rec.ID, tc.edit); err != nil {
					t.Error(err)
				}
			}
			got, err := e.st.Check(ctx, rec.ID, "default")
			if state.Code(err) != tc.want || (got.Account.ID != "") != (tc.want == "") {
				t.Errorf("account %q, %v; want %q", got.Account.ID, err, tc.want)
			}
		})
	}
}

// A check that fails says so only of what the connection still has. The operator gives the account its new id, or enters another
// credential, while the service looks at the old one: that one's refusal would show a connection that works as failing.
func TestAFailedCheckOvertakenByAChange(t *testing.T) {
	ctx := context.Background()
	old, next := canary.New("overtaken-old"), canary.New("overtaken-new")
	for _, tc := range []struct {
		name    string
		account string // whose the old credential turns out to be, "" when the service refuses it
		change  func(e *env, con string) error
		want    string
	}{
		{"nothing changed, another account", "7", nil, brokerlocal.CodeAccountMismatch},
		{"nothing changed, a refused credential", "", nil, brokerlocal.CodeAccountProbeFailed},
		{"the account is pinned to what the probe finds", "7", func(e *env, con string) error {
			_, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Account: ptr("7")})
			return err
		}, grant.RefusalRequestMismatch},
		{"another credential", "", func(e *env, con string) error {
			_, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: con, Slot: "default", Kind: store.KindToken, Secret: []byte(next)})
			return err
		}, grant.RefusalRequestMismatch},
		{"the credential deleted", "", func(e *env, con string) error { return e.st.LocalDeleteCredential(ctx, con, "default") }, grant.RefusalRequestMismatch},
		{"a change that touches neither", "", func(e *env, con string) error {
			_, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Status: ptr(brokerlocal.StatusDisabled)})
			return err
		}, brokerlocal.CodeAccountProbeFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
				Config: map[string]string{"host": "a.example.org"}, Ceiling: ptr(wide())})
			if err != nil {
				t.Fatal(err)
			}
			e.prober.set(old, "1")
			e.prober.set(next, "1")
			if _, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken, Secret: []byte(old)}); err != nil {
				t.Fatal(err)
			}
			if tc.account != "" {
				e.prober.set(old, tc.account)
			} else {
				delete(e.prober.accounts, old)
			}
			e.prober.during = func() {
				if tc.change == nil {
					return
				}
				if err := tc.change(e, rec.ID); err != nil {
					t.Error(err)
				}
			}
			if _, err := e.st.Check(ctx, rec.ID, "default"); state.Code(err) != tc.want {
				t.Errorf("%v; want %s", err, tc.want)
			}
		})
	}
}

// A NARROW may drop fence entries by a config value. It can't put another server first under a pinned account: the
// gateway chooses it, and nobody has said which account that is.
func TestNarrowKeepsTheAccountsServer(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	var m manifest.Manifest
	if err := json.Unmarshal(configManifest(t), &m); err != nil {
		t.Fatal(err)
	}
	m.Config = []manifest.ConfigField{{Name: "host", Pattern: `^[a-z0-9.-]+$`}, {Name: "mirror", Pattern: `^[a-z0-9.-]+$`}}
	m.Fence = map[string][]string{"default": {"https://{config.host}/api/v3/", "https://{config.mirror}/api/v3/"}}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	e.upgraded(b)
	add := func(account string) brokerlocal.ConnectionRecord {
		t.Helper()
		rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
			Config: map[string]string{"host": "a.example.org", "mirror": "b.example.org"}, Ceiling: ptr(wide())})
		if err != nil {
			t.Fatal(err)
		}
		if rec, err = e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Account: &account}); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	to := func(rec brokerlocal.ConnectionRecord, host, mirror string) *brokerv1.ChangeOutcome {
		t.Helper()
		next := rec
		next.Config = map[string]string{"host": host, "mirror": mirror}
		fence, err := manifest.ResolveFence(m, next.Config)
		if err != nil {
			t.Fatal(err)
		}
		next.Fence = fence
		return e.narrow(next)
	}
	pinned := add("1")
	expectOutcome(t, to(pinned, "b.example.org", "b.example.org"), brokerlocal.OutcomeRefused, brokerlocal.CodeWideningRequiresLocal)
	if got, _, _ := e.st.Record(pinned.ID); !reflect.DeepEqual(got, pinned) {
		t.Errorf("changed: %+v", got)
	}
	expectOutcome(t, to(pinned, "a.example.org", "a.example.org"), brokerlocal.OutcomeApplied, "")
	expectOutcome(t, to(add(""), "b.example.org", "b.example.org"), brokerlocal.OutcomeApplied, "")
}
