package main

import (
	"encoding/json"
	"errors"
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
	apply := func(edit func(*settingsJSON)) string {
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
		return store.ok("settings", "apply", "--file", file)
	}
	allow := []string{"pool", "managing-app", "allow", app, "--allow-changes"}
	if out := apply(func(s *settingsJSON) { s.MaxInflight++ }); !strings.Contains(out, "goes by its managing app's") || !strings.Contains(out, "--own-cap") {
		t.Errorf("another setting: %s", out)
	}
	if out := apply(func(s *settingsJSON) { s.CreationCap.Access = "read" }); !strings.Contains(out, "of its own") || !strings.Contains(out, "--follow-app") {
		t.Errorf("another cap: %s", out)
	}
	h.says(t, allow, "the stores of "+workspace+" keep the creation cap", "--follow-app")
	if c := h.connected(t, workspace); c.Access != "read" {
		t.Errorf("the store's own cap is read only, and a new connection has %s", c.Access)
	}
	if _, err := store.cmd("settings", "apply", "--follow-app", "--own-cap"); err == nil {
		t.Error("both flags at once are taken")
	}
	store.says(t, []string{"settings", "apply", "--follow-app"}, "goes by its managing app's")
	if out := h.ok(allow...); strings.Contains(out, workspace) {
		t.Errorf("the store goes by the app's cap: %s", out)
	}
	h.opens(t, "back to the app's cap", workspace, true)

	// A gateway that narrowed a trifle while the app was read only holds writing back too.
	h.ok("pool", "managing-app", "allow", app, "--allow-changes=false")
	a := h.inUse(workspace)
	st, err := a.state.Settings()
	if err != nil {
		t.Fatal(err)
	}
	st.CreationCap.Rate.RPS--
	object, err := brokerlocal.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if out := a.state.Apply(t.Context(), &brokerv1.ChangeProposal{ChangeId: "chg_narrowed", Kind: state.KindSettings, Object: object}); out.GetCode() != "" {
		t.Fatal(out.GetCode())
	}
	h.says(t, allow, "Less is allowed in the stores of "+workspace, "--follow-app")
	store.says(t, []string{"settings", "apply", "--own-cap"}, "of its own")
	store.ok("settings", "apply", "--follow-app")
	h.opens(t, "without what the gateway narrowed", workspace, true)
}

// A cap that can't be read is shown, and doesn't keep the host from taking the app off the list.
func TestManagingAppsDamagedCap(t *testing.T) {
	f, h := newPool(t)
	_, app := f.Want(t, true)
	h.ok("pool", "managing-app", "allow", app, "--allow-changes")
	db, err := bolt.Open(filepath.Join(h.dir, registerFile), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte("creation_caps")).Put([]byte(app), []byte("x")) }), db.Close()); err != nil {
		t.Fatal(err)
	}
	h.ok("pool", "managing-app", "refuse", app)
	if s := h.status().ManagingApps; len(s) != 1 || s[0].NewStores || s[0].CreationCap.Access != "read" || !strings.Contains(s[0].Problem, "can't be read") {
		t.Errorf("status: %+v", s)
	}
	h.ok("pool", "managing-app", "allow", app, "--allow-changes")
	if s := h.status().ManagingApps; len(s) != 1 || s[0].Problem != "" || s[0].CreationCap.Access != "read_write" {
		t.Errorf("set again: %+v", s)
	}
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
