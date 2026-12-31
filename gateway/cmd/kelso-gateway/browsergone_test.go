package main

import (
	"bytes"
	"path/filepath"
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
