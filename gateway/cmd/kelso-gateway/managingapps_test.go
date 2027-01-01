package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// The whole life of a managing app through the host commands, and its entries in the home workspace's log.
func TestManagingAppCommands(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := t.TempDir()
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(dir, "state"))
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	jwks := func(kid string, more map[string]string) string {
		k := tokenstest.NewES256().JWK()
		k["kid"] = kid
		for n, v := range more {
			k[n] = v
		}
		b, err := json.Marshal(map[string]any{"keys": []any{k}})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, kid+".json")
		if err := os.WriteFile(p, b, 0o600); err != nil { // #nosec G703 -- the test's own directory
			t.Fatal(err)
		}
		return p
	}
	add := []string{"admin", "managing-apps", "add", "--name", "Board", "--automation", "interactive", "--mint-taint-floor", "none",
		"--users-per-hour", "5000", "--destructions-per-hour", "none", "--connector", "github", "--operation", "github.issue.*",
		"--scope", "ops:read"}
	refused := func(want string, args ...string) {
		t.Helper()
		var out, errb bytes.Buffer
		if err := run(t.Context(), args, &out, &errb); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: %v, want %q\n%s", args, err, want, out.String())
		}
	}
	for _, flag := range []string{"--automation", "--mint-taint-floor", "--users-per-hour", "--destructions-per-hour"} {
		var without []string
		for i := 0; i < len(add); i++ {
			if add[i] == flag {
				i++
				continue
			}
			without = append(without, add[i])
		}
		refused(flag+" must be stated", without...)
	}
	refused("public", append(add, "--act-jwks-file", jwks("private", map[string]string{"d": "AAAA"}))...)

	out := cli(t, append(add, "--act-jwks-file", jwks("a1", nil))...)
	id := regexp.MustCompile(`app_[a-z0-9]+`).FindString(out)
	for _, want := range []string{"active", "outward ask", "http false, graphql false, mcp tools false", "destructions_per_hour  none", "manage key"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, out)
		}
	}
	do := func(cmd string, args ...string) string {
		t.Helper()
		return cli(t, append([]string{"admin", "managing-apps", cmd, "--app", id}, args...)...)
	}
	if out := do("change", "--loosest-outward", "allow"); !strings.Contains(out, "outward allow") || !strings.Contains(out, "github.issue.*") ||
		!strings.Contains(out, "5000") {
		t.Fatalf("a change touched more than it named:\n%s", out)
	}
	do("add-key", "--set", "act", "--jwks-file", jwks("a2", nil))
	if out := do("retire-key", "--kid", "a1"); !strings.Contains(out, "retired ") {
		t.Fatalf("retired:\n%s", out)
	}
	if out := do("stop"); !strings.Contains(out, "stopped") {
		t.Fatalf("stopped:\n%s", out)
	}
	if out := cli(t, "admin", "managing-apps", "list"); !strings.Contains(out, "stopped") || !strings.Contains(out, id) {
		t.Fatalf("list:\n%s", out)
	}
	do("start")
	st, err := store.Open(t.Context(), db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	run := storetest.NewWorkspace(t, db, st, "run", nil).ID
	storetest.Manage(t, db, string(run), id)
	if out := do("stop"); strings.Contains(out, "drafts") {
		t.Fatalf("drafts where there are none:\n%s", out)
	}
	do("start")
	storetest.Keep(t, st, run, "Q1", "Q2")
	if out := do("stop"); !strings.Contains(out, "2 scheduled drafts are kept") {
		t.Fatalf("stopped without a word on the drafts:\n%s", out)
	}
	do("start")
	refused("app_…", "admin", "managing-apps", "stop", "--app", "Board")
	fix := team.New(t, db)
	if n := fix.Scalar(`SELECT count(*) FROM audit_entries WHERE entry->>'event' LIKE 'managing_app.%'`).(int64); n != 10 {
		t.Fatalf("%d entries in the log, want 10", n)
	}
	settings := filepath.Join(dir, "connect.json")
	if err := os.WriteFile(settings, []byte(`{"name":"Board","return_urls":["https://product.test/connected"],"connectors":["github"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	do("connect-settings", "--file", settings)
	var got struct {
		Name       string
		ReturnURLs []string `json:"return_urls"`
		Connectors []string
	}
	if err := json.Unmarshal([]byte(do("connect-settings")), &got); err != nil {
		t.Fatal(err)
	}
	if got.Name != "Board" || len(got.ReturnURLs) != 1 || got.ReturnURLs[0] != "https://product.test/connected" || len(got.Connectors) != 1 || got.Connectors[0] != "github" {
		t.Fatal("host settings did not round-trip")
	}
}

// Root's key files are read before the command becomes the state's owner, who may not see them.
func TestManagingAppsOpensKeyFilesFirst(t *testing.T) {
	for cmd, want := range map[string]bool{"add": true, "add-key": true, "stop": false, "change": false} {
		if got := opensFilesFirst([]string{"admin", "managing-apps", cmd}); got != want {
			t.Errorf("%s: %t", cmd, got)
		}
	}
}

// Host settings reject unknown or appended JSON before opening the state, and their file is read as the operator.
func TestManagingAppConnectSettingsFile(t *testing.T) {
	app := "app_" + strings.Repeat("a", 26)
	for _, raw := range []string{`{"name":"Board","html":"<script>"}`, `{"name":"Board"} {"name":"Other"}`, `null`} {
		var stderr bytes.Buffer
		_, err := parseManagingApps([]string{"connect-settings", "--app", app, "--file", "settings.json"}, func(string) ([]byte, error) { return []byte(raw), nil }, &stderr)
		if err == nil {
			t.Errorf("accepted invalid settings JSON")
		}
	}
	if !opensFilesFirst([]string{"admin", "managing-apps", "connect-settings"}) {
		t.Fatal("settings read after dropping operator privileges")
	}
}
