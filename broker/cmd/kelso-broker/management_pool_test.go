package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// newPoolState is the state of one workspace of a pool, without a running broker, and the stores behind it.
func newPoolState(t *testing.T) (*state.State, *store.Store, *store.Limits) {
	t.Helper()
	ctx, dir := context.Background(), t.TempDir()
	if err := localfile.Create(filepath.Join(dir, "keyring")); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(filepath.Join(dir, "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	limits, err := store.OpenLimits(ctx, store.LimitsOptions{Path: filepath.Join(dir, "limits.db"), KeyWrapper: kr, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limits.Close() })
	const workspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr, Workspace: workspace,
		BrokerGroup: "bgr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Managed: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sealing, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t)
	s, err := state.New(ctx, state.Config{Store: st, Limits: limits, Manifests: h.opts.manifests, Workspace: workspace,
		BrokerID: "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa", Sealing: sealing, Prober: noProbe{}, Signer: cose.Ed25519Signer{Kid: "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa", Priv: priv}})
	if err != nil {
		t.Fatal(err)
	}
	return s, st, limits
}

// What `ceiling apply --allow-changes` doesn't name stays on the account's limit, so its answer says that the connection may do
// less than the ceiling it prints.
func TestAllowChangesNamesTheAccountsLimits(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newPoolState(t)
	s.SetGatewayFileProtocol(grant.FileProtocol)
	account, yes := "583231", true
	var cons []string
	for range 2 {
		rec, err := s.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Account: &account, AllowSharedAccount: &yes}); err != nil {
			t.Fatal(err)
		}
		cons = append(cons, rec.ID)
	}
	const note = "has limits of its own"
	open := func() string {
		t.Helper()
		rec, err := s.LocalEditConnection(ctx, cons[1], state.LocalEdit{AllowChanges: true})
		if err != nil {
			t.Fatal(err)
		}
		return changesAllowed(&app{state: s}, rec).Notice
	}
	if got := open(); strings.Contains(got, note) {
		t.Errorf("nothing else is limited: %q", got)
	}
	c := brokerlocal.DefaultCreationCap()
	c.Ops = []string{"github.issue.get"}
	if _, err := s.LocalEditConnection(ctx, cons[0], state.LocalEdit{Ceiling: &c}); err != nil {
		t.Fatal(err)
	}
	if got := open(); !strings.Contains(got, note) {
		t.Errorf("the account allows one action: %q", got)
	}
}

// A sign-in only to read isn't a limit of the account nor part of the ceiling: both answers say it beside, and what `ceiling show`
// prints can be applied again without making it permanent.
func TestTheHostSeesThatASignInOnlyReads(t *testing.T) {
	ctx := context.Background()
	s, st, _ := newPoolState(t)
	s.SetGatewayFileProtocol(grant.FileProtocol)
	a := &app{state: s}
	rec, err := s.LocalAddConnection(ctx, state.LocalConnection{Connector: "linear", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := s.LocalEditConnection(ctx, rec.ID, state.LocalEdit{AllowChanges: true})
	if err != nil {
		t.Fatal(err)
	}
	const note, limits = "signed in only to read", "has limits of its own"
	for version, variant := range []string{"oauth_app", "oauth_app_read"} {
		n, err := st.NewGeneration()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.CommitRotated(ctx, store.Credential{Connection: rec.ID, Slot: brokerlocal.SlotDefault, Kind: store.KindOAuth2,
			Variant: variant, Secret: store.NewSecret([]byte("x")), Generation: n}, uint32(version)); err != nil {
			t.Fatal(err)
		}
		reads := variant == "oauth_app_read"
		if got := changesAllowed(a, opened).Notice; strings.Contains(got, note) != reads || strings.Contains(got, limits) {
			t.Errorf("%s, opened: %q", variant, got)
		}
		raw, err := json.Marshal(connectionArgs{Connection: rec.ID})
		if err != nil {
			t.Fatal(err)
		}
		v, err := ceilingShow(ctx, a, raw)
		if err != nil {
			t.Fatal(err)
		}
		shown, _ := v.(ceilingShownJSON)
		if shown.Ceiling.Access != brokerlocal.AccessReadWrite || strings.Contains(shown.Notice, note) != reads {
			t.Errorf("%s, shown: %+v", variant, shown)
		}
		var out, beside bytes.Buffer
		result, err := json.Marshal(shown)
		if err != nil {
			t.Fatal(err)
		}
		if err := (&env{stdout: &out, stderr: &beside}).printCeiling(controlResponse{OK: true, Result: result}); err != nil {
			t.Fatal(err)
		}
		var again ceilingJSON
		if err := readJSONInput("", &env{stdin: &out}, &again); err != nil || again.Access != brokerlocal.AccessReadWrite || strings.Contains(beside.String(), note) != reads {
			t.Errorf("%s, printed: %+v, %v, beside it %q", variant, again, err, beside.String())
		}
	}
}

// In a managed workspace the browser connects a connection that is wider than the cap, and cuts it. So the answer doesn't send the
// host to connect it by hand, and says when to open it. That holds for one that was disconnected and has its account still.
func TestAllowChangesSaysThatASignInCutsIt(t *testing.T) {
	ctx := context.Background()
	s, st, _ := newPoolState(t)
	s.SetGatewayFileProtocol(grant.FileProtocol)
	rec, err := s.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what string
		do   func(tx *store.Tx, rec brokerlocal.ConnectionRecord) error
		cut  bool
	}{
		{"never connected", func(*store.Tx, brokerlocal.ConnectionRecord) error { return nil }, true},
		{"disconnected", func(tx *store.Tx, rec brokerlocal.ConnectionRecord) error {
			rec.Account = "583231"
			return errors.Join(tx.PutRecord(rec), tx.IndexAccountAt(rec.Connector, "", rec.Account, rec.ID))
		}, true},
		{"named by the host", func(tx *store.Tx, rec brokerlocal.ConnectionRecord) error { return tx.SetPinGiven(rec.ID) }, false},
	} {
		if err := st.Update(func(tx *store.Tx) error {
			now, _, err := tx.Record(rec.ID)
			return errors.Join(err, c.do(tx, now))
		}); err != nil {
			t.Fatal(err)
		}
		opened, err := s.LocalEditConnection(ctx, rec.ID, state.LocalEdit{AllowChanges: true})
		if err != nil {
			t.Fatal(err)
		}
		got := changesAllowed(&app{state: s}, opened).Notice
		if strings.Contains(got, "next sign-in cuts it") != c.cut || strings.Contains(got, "can't connect") || strings.Contains(got, "widening_requires_local") {
			t.Errorf("%s: %q", c.what, got)
		}
	}
}

// In a pool a lock stays with the account when its connection is deleted. The host has to see it, and to be told what
// ends it: nothing else in the lists names it any more. The same for one that moved to another account.
func TestAccountLocksOnTheHost(t *testing.T) {
	ctx := context.Background()
	s, st, limits := newPoolState(t)
	a := &app{state: s}
	edit := func(con string, e state.LocalEdit) {
		t.Helper()
		if _, err := s.LocalEditConnection(ctx, con, e); err != nil {
			t.Fatal(err)
		}
	}
	add := func() string {
		t.Helper()
		rec, err := s.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1})
		if err != nil {
			t.Fatal(err)
		}
		account, yes := "583231", true
		edit(rec.ID, state.LocalEdit{Account: &account, AllowSharedAccount: &yes})
		return rec.ID
	}
	run := func(f func(context.Context, *app, json.RawMessage) (any, error), args any) any {
		t.Helper()
		b, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		out, err := f(ctx, a, b)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	con, other := add(), add()
	run(lockSet, lockArgs{Connection: con, Full: true})
	if err := s.LocalDeleteConnection(ctx, con); err != nil {
		t.Fatal(err)
	}

	m := run(manageShow, struct{}{}).(manageJSON)
	if len(m.Locks) != 0 || len(m.AccountLocks) != 1 || len(m.AccountLocks[0].Gone) != 1 || m.AccountLocks[0].Gone[0] != con ||
		!*m.AccountLocks[0].Full || m.AccountLocks[0].Clear != "kelso-broker lock clear "+m.AccountLocks[0].ID+" --account" {
		t.Fatalf("manage show: %+v", m)
	}
	if l := run(connectionList, struct{}{}).([]recordJSON); len(l) != 1 || l[0].Lock != "" || l[0].AccountLock != "full" {
		t.Fatalf("connection list: %+v", l)
	}
	out := run(lockClear, lockClearArgs{Connection: other}).(string)
	if !strings.Contains(out, "stays locked, by "+con) || !strings.Contains(out, "lock clear "+other+" --account") {
		t.Fatalf("lock clear: %s", out)
	}
	if out := run(manageReset, modeArgs{Mode: "remote"}).(string); !strings.Contains(out, "those on accounts stay") {
		t.Fatalf("manage reset: %s", out)
	}
	if out := run(lockClear, lockClearArgs{Connection: con, Account: true}).(string); !strings.Contains(out, "locked before is unlocked") {
		t.Fatalf("lock clear --account: %s", out)
	}
	if m := run(manageShow, struct{}{}).(manageJSON); len(m.AccountLocks) != 0 {
		t.Fatalf("after the clear: %+v", m)
	}

	// A connection moved away: its id ends the lock of the account it has now, and the host is told what ends the other.
	run(lockSet, lockArgs{Connection: other, Full: true})
	left := run(manageShow, struct{}{}).(manageJSON).AccountLocks[0].ID
	second := "480938"
	edit(other, state.LocalEdit{Account: &second})
	for _, args := range []lockClearArgs{{Connection: other}, {Connection: other, Account: true}, {Connection: other}} {
		if out := run(lockClear, args).(string); !strings.Contains(out, "kelso-broker lock clear "+left+" --account ends") {
			t.Fatalf("lock clear %+v: %s", args, out)
		}
	}
	if _, err := lockClear(ctx, a, json.RawMessage(`{"connection":"`+left+`"}`)); err == nil {
		t.Fatal("an account's lock ended without --account")
	}

	// One account can't be read: the other one is still shown, and the list goes on.
	run(lockSet, lockArgs{Connection: other, Full: true})
	third, broken := add(), "480939"
	edit(third, state.LocalEdit{Account: &broken})
	run(lockSet, lockArgs{Connection: third, Full: true})
	var damaged string
	for _, l := range run(manageShow, struct{}{}).(manageJSON).AccountLocks {
		if len(l.Connections) == 1 && l.Connections[0] == third {
			damaged = l.ID
		}
	}
	if err := st.Update(func(tx *store.Tx) error {
		var name []byte
		if err := tx.EachLimit(limits, func(n []byte, lim store.AccountLimit, _ error) error {
			if _, ok := lim.Locks[third]; ok {
				name = n
			}
			return nil
		}); err != nil {
			return err
		}
		return tx.PutLimitNamed(name, store.AccountLimit{Ceiling: brokerlocal.DefaultCreationCap(), Locks: map[string]brokerlocal.Lock{third: {}}})
	}); err != nil {
		t.Fatal(err)
	}
	m = run(manageShow, struct{}{}).(manageJSON)
	if len(m.AccountLocks) != 3 || len(m.Locks) != 2 {
		t.Fatalf("manage show: %+v", m)
	}
	for _, l := range m.AccountLocks {
		if (l.ID == damaged) != (l.Error != "") || (l.Error == "") != (l.Clear != "" && l.Full != nil && l.Max != nil) {
			t.Fatalf("manage show: %+v, %s can't be read", l, damaged)
		}
	}
	for _, r := range run(connectionList, struct{}{}).([]recordJSON) {
		if want := map[string]string{other: "full", third: "unreadable"}[r.ID]; r.AccountLock != want {
			t.Fatalf("connection list: %s has %q, want %q", r.ID, r.AccountLock, want)
		}
	}
	if out := run(lockClear, lockClearArgs{Connection: left, Account: true}).(string); !strings.Contains(out, left+" is unlocked") {
		t.Fatalf("lock clear by the account: %s", out)
	}

	// A deleted connection may have locked the damaged one, which nobody can tell. The host is pointed to it and its repair.
	if out := run(lockClear, lockClearArgs{Connection: con, Account: true}).(string); !strings.Contains(out, "none that it locked is locked") ||
		!strings.Contains(out, "of 1 account can't be read") || !strings.Contains(out, "manage show") {
		t.Fatalf("lock clear of a deleted connection: %s", out)
	}
	for _, l := range run(manageShow, struct{}{}).(manageJSON).AccountLocks {
		if (l.ID == damaged) != strings.Contains(l.Repair, "kelso-broker limit reset "+damaged) {
			t.Fatalf("manage show: %+v, %s can't be read", l, damaged)
		}
	}
	if out := run(limitReset, limitResetArgs{Account: damaged}).(string); !strings.Contains(out, "what "+third+" ") || !strings.Contains(out, "is lost") {
		t.Fatalf("limit reset: %s", out)
	}
	for _, args := range []string{`{}`, `{"account":"` + damaged + `","all":true}`, `{"all":true}`, `{"account":"` + damaged + `"}`} {
		if _, err := limitReset(ctx, a, json.RawMessage(args)); err == nil {
			t.Fatalf("limit reset %s is taken", args)
		}
	}

	// Without an account of its own a connection stands for the one it locked, and keeps its own lock.
	none := ""
	edit(third, state.LocalEdit{Account: &none})
	out = run(lockClear, lockClearArgs{Connection: third, Account: true}).(string)
	if !strings.Contains(out, "that connection "+third+" locked before is unlocked") || !strings.Contains(out, "stays locked: kelso-broker lock clear "+third) {
		t.Fatalf("lock clear without an account: %s", out)
	}
}

type noProbe struct{}

func (noProbe) Probe(context.Context, state.ProbeRequest) (state.Account, error) {
	return state.Account{}, nil
}
