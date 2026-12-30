package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/keywrap"
)

// TestKeysRotateMAC (ADR-0053): keys rotate-mac rotates the MAC keys with an overlap, refuses one shorter than what
// they make lives, revokes on request, and audits each rotation.
func TestKeysRotateMAC(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	ctx := context.Background()
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	before := unsequencedAudit(t, h)
	out := cli(t, "keys", "rotate-mac")
	for _, want := range []string{"mac: new key", "event-cursor: new key", "the previous key verifies until"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range [][]string{
		{"keys", "rotate-mac", "--purpose", "data"},
		{"keys", "rotate-mac", "--purpose", "token-sign"},
		{"keys", "rotate-mac", "--overlap", "5m"},
		{"keys", "rotate-mac", "--overlap", "1d", "--revoke-previous"},
		{"keys", "rotate-mac", "--workspace", "nope"},
		{"keys", "rotate-mac", "--workspace", string(h.cfg.Workspace), "--all"},
	} {
		var o, e bytes.Buffer
		if err := run(ctx, bad, &o, &e); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
	out = cli(t, "keys", "rotate-mac", "--purpose", "mac", "--revoke-previous", "--all")
	if !strings.Contains(out, "mac: revoked") || !strings.Contains(out, string(h.cfg.Workspace)) {
		t.Fatalf("revoke output:\n%s", out)
	}
	ks, err := h.km.MACKeys(ctx, h.cfg.Workspace)
	if err != nil || len(ks) != 1 || ks[0].Version != 3 {
		t.Fatalf("MAC keys after the revocation: %+v %v", ks, err)
	}
	if n := unsequencedAudit(t, h) - before; n != 3 {
		t.Errorf("%d audit entries; want 3 (one per rotation)", n)
	}
	// A content tag's key checks for its own overlap, also when a later version was disabled before it.
	tags := contentTagKeys{h.km}
	third, err := tags.ContentTagKey(ctx, h.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := h.km.RotateMAC(ctx, h.cfg.Workspace, keywrap.PurposeMAC, keys.RotateSigningOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.km.DisableVersion(ctx, h.cfg.Workspace, keywrap.PurposeMAC, 4); err != nil {
		t.Fatal(err)
	}
	fifth, err := tags.ContentTagKey(ctx, h.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := tags.ContentTagKeys(ctx, h.cfg.Workspace); err != nil || !slices.EqualFunc(got, [][]byte{fifth, third}, bytes.Equal) {
		t.Fatalf("%d content tag keys, %v; want versions 5 and 3", len(got), err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := tags.ContentTagKeys(gone, h.cfg.Workspace); err == nil {
		t.Fatalf("%d content tag keys from a store that doesn't answer", len(got))
	}
}

// TestKeysRotateWorkspaceAndRewrap (ADR-0053): keys rotate-workspace rotates the data KEK and records its job; keys
// rewrap run moves the stored data keys, but leaves the audit pin to the serving gateway, whose sweep reseals it
// and retires the previous version; keys rewrap status shows each step.
func TestKeysRotateWorkspaceAndRewrap(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	ctx := context.Background()
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	wsp := h.cfg.Workspace
	// A pin sealed under data v1, as a serving gateway leaves it.
	if err := h.pins.Save(ctx, wsp, audit.Pin{}); err != nil {
		t.Fatal(err)
	}
	out := cli(t, "keys", "rotate-workspace", "--purpose", "data")
	if !strings.Contains(out, "data: new key") || !strings.Contains(out, "(version 2) active") {
		t.Fatalf("rotate-workspace:\n%s", out)
	}
	if out := cli(t, "keys", "rewrap", "status"); !strings.Contains(out, "data → v2: rewrapping, 0 moved") ||
		!strings.Contains(out, "broker_cas.key: 1 left under older versions") {
		t.Fatalf("status before the job ran:\n%s", out)
	}
	now := time.Now()
	var o, e bytes.Buffer
	if err := cmdKeysRewrap(ctx, "run", nil, func() time.Time { return now }, &o, &e); err != nil {
		t.Fatalf("rewrap run: %v %s", err, e.String())
	}
	if !strings.Contains(o.String(), "data → v2: rewrapped, 1 moved") {
		t.Fatalf("rewrap run:\n%s", o.String())
	}
	later := now.Add(rewrap.DefaultGrace + time.Minute)
	o.Reset()
	if err := cmdKeysRewrap(ctx, "run", []string{"--json"}, func() time.Time { return later }, &o, &e); err != nil {
		t.Fatal(err)
	}
	var st []rewrapStatus
	if err := json.Unmarshal(o.Bytes(), &st); err != nil || len(st) != 1 || st[0].State != rewrap.StateRewrapped ||
		st[0].LastError != "waiting for the serving gateway to reseal the audit pin" {
		t.Fatalf("a host run with the pin under v1: %s %v", o.String(), err)
	}
	if k, _ := h.km.Keys(ctx, wsp, keywrap.PurposeData); k[0].Status != keys.StatusRetiring {
		t.Fatalf("v1 retired while the pin needs it: %+v", k[0])
	}
	// The serving gateway's sweep reseals its pin and retires v1, audited.
	before := unsequencedAudit(t, h)
	clock := nowClock(func() time.Time { return later })
	r, err := newRewrapRunner(h.db, h.km, h.alog, h.pins, true, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{cfg: h.cfg, st: h.db, log: slog.New(slog.DiscardHandler), keys: h.km, audit: h.alog, rewrap: r, clock: clock}
	if _, err := g.runRewrapJobs(ctx, wsp); err != nil {
		t.Fatal(err)
	}
	if out := cli(t, "keys", "rewrap", "status"); !strings.Contains(out, "data → v2: retired, 1 moved, retired v1 at") {
		t.Fatalf("status after the gateway's sweep:\n%s", out)
	}
	if k, _ := h.km.Keys(ctx, wsp, keywrap.PurposeData); k[0].Status != keys.StatusDisabled {
		t.Fatalf("v1 after the retirement: %+v", k[0])
	}
	if _, ok, err := h.pins.Load(ctx, wsp); !ok || err != nil {
		t.Fatalf("the pin after the retirement: %v %v", ok, err)
	}
	if n := unsequencedAudit(t, h) - before; n != 1 {
		t.Errorf("%d audit entries; want 1 (key.retired)", n)
	}
	// Every purpose, and nothing left to do afterwards.
	cli(t, "keys", "rotate-workspace", "--all")
	if err := cmdKeysRewrap(ctx, "run", nil, func() time.Time { return later }, &o, &e); err != nil {
		t.Fatal(err)
	}
}

// TestRewrapSourcesCoverEveryWrappedColumn: every column that holds a data key wrapped by a workspace KEK has a
// re-wrap source, or a reason here why not. Otherwise the job would retire a version a row still needs.
func TestRewrapSourcesCoverEveryWrappedColumn(t *testing.T) {
	notMoved := map[string]string{
		"credentials_sealed.wrapped_dek": "sealed by the broker pool's own key, which the gateway never holds",
		"confirm_challenges.pkce":        "nothing writes the column; the first query that seals it adds its source",
	}
	// Columns excused because nothing writes them must stay unwritten: the first query that names one (a statement
	// naming its table and the column) needs a source.
	unwritten := map[string][]string{
		"confirm_challenges.pkce": {"pkce_wdek", "pkce_kref"},
	}
	queries := os.DirFS(filepath.Join("..", "..", "internal", "store", "queries"))
	err := fs.WalkDir(queries, ".", func(rel string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := fs.ReadFile(queries, rel)
		if err != nil {
			return err
		}
		for _, stmt := range strings.Split(string(b), "-- name:") {
			for name, cols := range unwritten {
				table, _, _ := strings.Cut(name, ".")
				for _, c := range cols {
					if strings.Contains(stmt, table) && strings.Contains(stmt, c) {
						t.Errorf("queries/%s uses %s: %s is now written, so it needs a re-wrap source (rewrapSources)", rel, c, name)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join("..", "..", "internal", "store", "migrations"))
	if err != nil {
		t.Fatal(err)
	}
	var schema strings.Builder
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			b, err := os.ReadFile(filepath.Join("..", "..", "internal", "store", "migrations", e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			schema.Write(b)
		}
	}
	table := regexp.MustCompile(`(?is)CREATE TABLE (\w+) \((.*?)\n\);`)
	column := regexp.MustCompile(`(?m)^\s+(\w+?)(_wdek|_sealed|wrapped_dek)\s+bytea`)
	added := regexp.MustCompile(`(?i)ALTER TABLE (\w+) ADD COLUMN (\w+?)(_wdek|_sealed|wrapped_dek)\s+bytea`)
	var found []string
	for _, m := range table.FindAllStringSubmatch(schema.String(), -1) {
		for _, c := range column.FindAllStringSubmatch(m[2], -1) {
			name := c[1]
			if c[2] == "wrapped_dek" {
				name = "wrapped_dek"
			}
			found = append(found, m[1]+"."+name)
		}
	}
	for _, m := range added.FindAllStringSubmatch(schema.String(), -1) {
		found = append(found, m[1]+"."+m[2])
	}
	names := map[string]bool{}
	for _, s := range rewrapSources() {
		names[s.Name()] = true
	}
	if len(found) < 5 {
		t.Fatalf("found only %v: the schema scan is broken", found)
	}
	for _, f := range found {
		if _, ok := notMoved[f]; ok {
			continue
		}
		if !names[f] {
			t.Errorf("%s holds a wrapped data key but no re-wrap source moves it (rewrapSources)", f)
		}
	}
	for n := range names {
		if !slices.Contains(found, n) {
			t.Errorf("source %s names no wrapped column in the schema", n)
		}
	}

	// The migrated schema itself, which the text scan above can miss (a column added with IF NOT EXISTS, renamed, or
	// written in another style): every column named like a wrapped data key or its key reference is covered.
	db := testkit.NewDB(t, migrations.FS)
	cols, err := db.Columns(context.Background(), `_(wdek|kref|sealed)$|^wrapped_dek$`)
	if err != nil {
		t.Fatal(err)
	}
	live := len(cols)
	for _, c := range cols {
		name := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(c, "_wdek"), "_kref"), "_sealed")
		if _, ok := notMoved[name]; !ok && !names[name] {
			t.Errorf("column %s holds a wrapped data key or its key reference, but no re-wrap source moves it (rewrapSources)", c)
		}
	}
	if live < 5 {
		t.Fatalf("found only %d wrapped columns in the migrated schema: the query is broken", live)
	}
}
