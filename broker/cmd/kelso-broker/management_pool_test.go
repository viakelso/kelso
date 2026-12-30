package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// In a pool a lock stays with the account when its connection is deleted. The host has to see it, and to be told what
// ends it: nothing else in the lists names it any more.
func TestLockOfADeletedConnectionIsShown(t *testing.T) {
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
	a := &app{state: s}
	add := func() string {
		t.Helper()
		rec, err := s.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1})
		if err != nil {
			t.Fatal(err)
		}
		account, yes := "583231", true
		if _, err := s.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Account: &account, AllowSharedAccount: &yes}); err != nil {
			t.Fatal(err)
		}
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
		!m.AccountLocks[0].Full || m.AccountLocks[0].Clear != "kelso-broker lock clear "+con+" --account" {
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
	if out := run(lockClear, lockClearArgs{Connection: con, Account: true}).(string); !strings.Contains(out, "is unlocked") {
		t.Fatalf("lock clear --account: %s", out)
	}
	if m := run(manageShow, struct{}{}).(manageJSON); len(m.AccountLocks) != 0 {
		t.Fatalf("after the clear: %+v", m)
	}
}

type noProbe struct{}

func (noProbe) Probe(context.Context, state.ProbeRequest) (state.Account, error) {
	return state.Account{}, nil
}
