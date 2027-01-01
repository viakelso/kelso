package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// The operator sees whether the log can be signed, and decides with their name. A decision that nothing asks for, or that
// nobody puts their name to, isn't taken.
func TestAuditPin(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_STATE_DIR", dir)
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	h, err := openHost(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if err := h.alog.Finish(t.Context(), h.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	do := func(want string, args ...string) {
		t.Helper()
		var out, errb bytes.Buffer
		err := run(t.Context(), append([]string{"admin", "audit-pin"}, args...), &out, &errb)
		got := out.String()
		if err != nil {
			got = "refused: " + err.Error()
		}
		if !strings.Contains(got, want) || strings.HasPrefix(want, "refused") != (err != nil) {
			t.Errorf("%v: %s, want %q", args, got, want)
		}
	}
	do("nothing to decide")
	do("refused: audit: the log can be signed", "--adopt", "--by", "Olive")

	pin := filepath.Join(dir, "audit-pins", string(h.cfg.Workspace)+".pin")
	if err := os.Remove(pin); err != nil {
		t.Fatal(err)
	}
	do("--adopt --by NAME")
	do("refused: admin audit-pin: say who decides", "--adopt")
	do("refused: admin audit-pin: give --adopt or", "--adopt", "--go-on-without", "--by", "Olive")
	do("refused: admin audit-pin: --by has", "--adopt", "--by", "Ol\nive")
	do("refused: the workspace isn't being deleted", "--go-on-without", "--by", "Olive")
	if _, err := os.Stat(pin); err == nil {
		t.Fatal("a refusal made a pin")
	}
	do("counts as it is", "--adopt", "--by", " Olive ")
	do("nothing to decide")
	if err := h.alog.Finish(t.Context(), h.cfg.Workspace); err != nil {
		t.Errorf("after the adoption: %v", err)
	}
	if got := storetest.Column(t, db, `SELECT entry->>'event' FROM audit_entries WHERE entry->>'event' = 'audit.pin_adopted'`); len(got) != 1 {
		t.Errorf("the audit log has %q", got)
	}
	if got := storetest.Column(t, db, `SELECT id FROM audit_entries WHERE entry->>'event' = 'audit.pin_adopted' AND convert_from(content, 'UTF8') LIKE ALL (ARRAY['%"Olive"%', '%pin_lost%'])`); len(got) != 1 {
		t.Errorf("the entry doesn't say who decided and why")
	}
}
