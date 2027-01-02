package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// connected has the gateway ask for everything in a new connection of a store, and returns what it may do.
func (h *testPool) connected(t *testing.T, workspace string) brokerlocal.Ceiling {
	t.Helper()
	a := h.inUse(workspace)
	if a == nil {
		t.Fatal("the store isn't in use")
	}
	m, _ := a.state.Manifests().Get("github", 1)
	fence, err := manifest.ResolveFence(m.Manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.cons++
	id := "con_" + strings.Repeat("a", 26-h.cons) + strings.Repeat("b", h.cons)
	asked := changesCap()
	object, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: brokerlocal.Version, ID: id, Connector: "github", Major: 1, Config: map[string]string{},
		Fence: fence, Slots: manifest.Slots(m.Manifest), Scope: brokerlocal.ScopeShared, Status: brokerlocal.StatusActive, Ceiling: asked})
	if err != nil {
		t.Fatal(err)
	}
	out := a.state.Apply(t.Context(), &brokerv1.ChangeProposal{ChangeId: "chg_" + id, Kind: state.KindCreate, ConnectionId: id, Object: object})
	if out.GetCode() != "" {
		t.Fatalf("%s: %s", out.GetStatus(), out.GetCode())
	}
	rec, _, err := a.state.Record(id)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Ceiling
}

func (h *testPool) opens(t *testing.T, what, workspace string, changes bool) {
	t.Helper()
	c := h.connected(t, workspace)
	if got := c.Access == "read_write" && c.Raw == "allow" && c.MCP == "allow" && c.Files == "allow"; got != changes || !changes && c.Access != "read" {
		t.Errorf("%s: a new connection has %+v, want changes %t", what, c, changes)
	}
}

func (h *testPool) says(t *testing.T, args []string, want ...string) {
	t.Helper()
	out := h.ok(args...)
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("%v doesn't say %q:\n%s", args, w, out)
		}
	}
}

// One setting of the host holds for every store of a managing app and for no other app's. It survives a restart, and nothing but a
// flag changes it.
func TestManagingAppsCreationCap(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	first, appOne := f.Want(t, true)
	second, appTwo := f.Want(t, true)
	allow := func(app string, flags ...string) []string {
		return append([]string{"pool", "managing-app", "allow", app}, flags...)
	}
	h.says(t, allow(appOne), "read only", appOne+" --allow-changes")
	h.says(t, allow(appTwo), "read only")
	h.pool.pool.Reconnect()
	h.tunnelOf(t, first)
	h.tunnelOf(t, second)
	h.opens(t, "without a setting", first, false)

	h.says(t, allow(appOne, "--allow-changes"), "may also be changed", "Not changed: accounts that were connected before", "--allow-changes=false")
	h.opens(t, "a store that was there", first, true)
	h.opens(t, "another product's store", second, false)
	a := h.inUse(first)
	if recs, err := a.state.Records(); err != nil || len(recs) != 2 || recs[0].Ceiling.Access == recs[1].Ceiling.Access {
		t.Errorf("the connection that was there has another ceiling now: %+v, %v", recs, err)
	}
	h.says(t, allow(appOne), "may also be changed")
	h.opens(t, "allowed again without a flag", first, true)
	h.ok("pool", "managing-app", "refuse", appOne)
	h.opens(t, "an app that gets no new stores", first, true)
	if _, err := h.cmd("pool", "managing-app", "refuse", appOne, "--allow-changes"); err == nil {
		t.Error("refuse takes the flag")
	}
	caps := map[string][2]any{}
	for _, m := range h.status().ManagingApps {
		caps[m.App] = [2]any{m.NewStores, m.CreationCap.Access}
	}
	if len(caps) != 2 || caps[appOne] != [2]any{false, "read_write"} || caps[appTwo] != [2]any{true, "read"} {
		t.Errorf("status: %v", caps)
	}

	h.stop(t)
	h.start(t)
	h.tunnelOf(t, first)
	h.tunnelOf(t, second)
	h.opens(t, "after a restart", first, true)
	h.opens(t, "another product's store after a restart", second, false)
	h.says(t, allow(appOne, "--allow-changes=false"), "read only", "Not changed: accounts that are connected now")
	h.opens(t, "closed again", first, false)

	// Set while the pool is down, before the product has a store.
	h.stop(t)
	third, appThree := f.Want(t, true)
	h.ok(allow(appThree, "--allow-changes")...)
	h.start(t)
	h.tunnelOf(t, third)
	h.opens(t, "a new store", third, true)
}

// What the host chose for one store is named when the app's setting changes, and stays.
func TestManagingAppsCapNamesTheStoresWithTheirOwn(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	workspace, app := f.Want(t, true)
	h.ok("pool", "managing-app", "allow", app, "--allow-changes")
	h.pool.pool.Reconnect()
	h.tunnelOf(t, workspace)
	store := *h
	store.dir = filepath.Join(h.dir, storesDir, workspace)
	shown := store.ok("settings", "show")
	apply := func(edit func(*settingsJSON)) {
		t.Helper()
		var s settingsJSON
		if err := json.Unmarshal([]byte(shown), &s); err != nil {
			t.Fatal(err)
		}
		edit(&s)
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "settings.json")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		store.ok("settings", "apply", "--file", file)
	}
	apply(func(s *settingsJSON) { s.CreationCap.Access = "read" })
	h.says(t, []string{"pool", "managing-app", "allow", app, "--allow-changes"}, "the stores of "+workspace+" keep the creation cap")
	if c := h.connected(t, workspace); c.Access != "read" {
		t.Errorf("the store's own cap is read only, and a new connection has %s", c.Access)
	}
	apply(func(*settingsJSON) {})
	if out := h.ok("pool", "managing-app", "allow", app, "--allow-changes"); strings.Contains(out, "keep the creation cap") {
		t.Errorf("the store was given the app's cap: %s", out)
	}
	h.opens(t, "given the app's cap", workspace, true)
}

// A store from a backup goes by the host's present setting, not by the one it had then. A register from before there was such a
// setting leaves its stores read only.
func TestManagingAppsCapAfterARestore(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	workspace, app := f.Want(t, true)
	h.ok("pool", "managing-app", "allow", app, "--allow-changes")
	h.pool.pool.Reconnect()
	h.tunnelOf(t, workspace)
	h.opens(t, "before the backup", workspace, true)
	h.stop(t)
	path := filepath.Join(h.dir, storesDir, workspace)
	kept := filepath.Join(t.TempDir(), "store")
	if err := os.CopyFS(kept, os.DirFS(path)); err != nil {
		t.Fatal(err)
	}
	h.ok("pool", "managing-app", "allow", app, "--allow-changes=false")
	h.start(t)
	h.tunnelOf(t, workspace)
	h.stop(t)
	b, err := os.ReadFile(filepath.Join(kept, storeFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, storeFile), b, 0o600); err != nil { //nolint:gosec // G703: a folder of this test alone
		t.Fatal(err)
	}
	h.start(t)
	h.tunnelOf(t, workspace)
	h.opens(t, "a store from before the host closed it", workspace, false)
	h.stop(t)

	h.ok("pool", "managing-app", "allow", app, "--allow-changes")
	db, err := bolt.Open(filepath.Join(h.dir, registerFile), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte("creation_caps")) }); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	h.start(t)
	h.tunnelOf(t, workspace)
	h.opens(t, "a register without the setting", workspace, false)
}
