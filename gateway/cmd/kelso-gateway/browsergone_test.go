package main

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A workspace that nobody is left in can be deleted although a provider never says that a browser ended: the operator finds the
// browser and says so. As long as the workspace is open, its own people decide.
func TestBrowserGone(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	st, err := store.Open(t.Context(), db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	w := storetest.NewWorkspace(t, db, st, "bob", nil)
	id := storetest.SeedBrowserRun(t, db, w.ID, string(w.Owner))
	do := func(args ...string) (string, error) {
		var out, errb bytes.Buffer
		err := run(t.Context(), append([]string{"admin", "browser-gone"}, args...), &out, &errb)
		return out.String(), err
	}
	if out, err := do(); err != nil || strings.Contains(out, id) {
		t.Fatalf("another workspace's browser is listed: %s, %v", out, err)
	}
	if out, err := do("--workspace", string(w.ID)); err != nil || !strings.Contains(out, id) || !strings.Contains(out, "acme") {
		t.Fatalf("the list is %s, %v", out, err)
	}
	if _, err := do("--workspace", string(w.ID), "--run", id); err == nil || !strings.Contains(err.Error(), "isn't being deleted") {
		t.Fatalf("in an open workspace: %v", err)
	}
	if err := st.CloseWorkspace(t.Context(), w.ID, 1, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := do("--run", id); err == nil {
		t.Fatal("found in another workspace")
	}
	if _, err := do("--workspace", string(w.ID), "--run", id); err != nil {
		t.Fatal(err)
	}
	if out, err := do("--workspace", string(w.ID)); err != nil || strings.Contains(out, id) {
		t.Fatalf("after the word the list is %s, %v", out, err)
	}
	if got := storetest.Column(t, db, `SELECT id FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = 'browser.said_ended'`, string(w.ID)); len(got) != 1 {
		t.Errorf("the audit log has %q", got)
	}
}

// A lost worker never says that its browsers are gone. In a workspace that is being deleted nobody may be left to give it up
// either, so the operator does. Only that frees the deletion, and only for the worker that was named.
func TestBrowserGoneForAWorker(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	st, err := store.Open(t.Context(), db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	w := storetest.NewWorkspace(t, db, st, "bob", nil)
	wsp := string(w.ID)
	storetest.SeedBrowserWorkers(t, db, w.ID)
	do := func(args ...string) (string, error) {
		var out, errb bytes.Buffer
		err := run(t.Context(), append([]string{"admin", "browser-gone"}, args...), &out, &errb)
		return out.String(), err
	}
	if out, err := do(); err != nil || strings.Contains(out, "brh_") {
		t.Fatalf("another workspace's worker is listed: %s, %v", out, err)
	}
	out, err := do("--workspace", wsp)
	if err != nil || !strings.Contains(out, "brh_lost") || !strings.Contains(out, "bank, shop") || !strings.Contains(out, "brh_other") || !regexp.MustCompile(`brh_idle +active +cellar +news +none`).MatchString(out) {
		t.Fatalf("the list is %s, %v", out, err)
	}
	status := func() string {
		return strings.Join(storetest.Column(t, db, `SELECT status FROM browser_hosts WHERE workspace_id = $1 ORDER BY id`, wsp), " ")
	}
	if _, err := do("--workspace", wsp, "--worker", "brh_lost"); err == nil || !strings.Contains(err.Error(), "isn't being deleted") || status() != "active active active" {
		t.Fatalf("in an open workspace: %v, %s", err, status())
	}
	if err := st.CloseWorkspace(t.Context(), w.ID, 1, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := do("--worker", "brh_lost"); err == nil {
		t.Fatal("found in another workspace")
	}
	if _, err := do("--workspace", wsp, "--worker", "brh_lost", "--run", "brr_x"); err == nil || status() != "active active active" {
		t.Fatalf("both at once: %v, %s", err, status())
	}
	if _, err := do("--workspace", wsp, "--worker", "brh_lost"); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != "active gone active" {
		t.Errorf("the workers are %s", got)
	}
	if out, err := do("--workspace", wsp); err != nil || strings.Contains(out, "brh_lost") || !strings.Contains(out, "brh_other") {
		t.Errorf("after the word the list is %s, %v", out, err)
	}
	// A worker that has confirmed holds nothing up, unless a browser may still run there.
	storetest.Column(t, db, `UPDATE browser_hosts SET profiles_deleted_at = now() WHERE workspace_id = $1 RETURNING id`, wsp)
	if out, err := do("--workspace", wsp); err != nil || strings.Contains(out, "brh_idle") || !strings.Contains(out, "brh_other") {
		t.Errorf("after they confirmed the list is %s, %v", out, err)
	}
	if got := storetest.Column(t, db, `SELECT convert_from(content, 'UTF8')::jsonb->>'via' FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = 'browser.host_gone'`, wsp); len(got) != 1 || got[0] != "host" {
		t.Errorf("the audit log has %q", got)
	}
}
