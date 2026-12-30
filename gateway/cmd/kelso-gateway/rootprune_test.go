package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// rootUnder returns the root versions the workspace's stored keys are wrapped under.
func rootUnder(t *testing.T, dir string, wsp keywrap.WorkspaceID) []uint32 {
	t.Helper()
	h, err := openHost(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	got, err := envelope.New(rootkey.FromKeyring(h.kr), keys.NewMaterial(h.db)).RootVersions(context.Background(), wsp)
	if err != nil {
		t.Fatal(err)
	}
	var out []uint32
	for _, r := range got {
		out = append(out, r.Version)
	}
	return out
}

// withKeys gives a new workspace, besides the one init bootstrapped, a data and a MAC key in the database.
func withKeys(t *testing.T, dir string) keywrap.WorkspaceID {
	t.Helper()
	ctx := context.Background()
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	wsp := keywrap.WorkspaceID(ids.New(ids.PrefixWorkspace))
	env := keys.Envelope(h.kr, h.db)
	for _, p := range []keywrap.Purpose{keywrap.PurposeData, keywrap.PurposeMAC} {
		if _, err := env.Rotate(ctx, wsp, p); err != nil {
			t.Fatal(err)
		}
	}
	return wsp
}

// keys rotate-root rewraps every workspace with stored keys, not only the one this host's config names; a workspace
// that fails doesn't stop the others, the run reports it and fails, and --rewrap-only finishes what is left once the
// cause is gone. keys prune-root refuses to retire a version any stored key still needs.
func TestRotateRootRewrapsEveryWorkspaceAndResumes(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	ctx := context.Background()
	own := keywrap.WorkspaceID(initJSON(t, "--origin", "https://gw.test").Workspace)
	other, broken := withKeys(t, dir), withKeys(t, dir)

	out := cli(t, "keys", "rotate-root")
	if !strings.Contains(out, "new root key version 2") || !strings.Contains(out, "3 workspaces: ") {
		t.Fatalf("keys rotate-root:\n%s", out)
	}
	for _, w := range []keywrap.WorkspaceID{own, other, broken} {
		if !strings.Contains(out, "workspace "+string(w)+": ") {
			t.Errorf("rotate-root didn't name workspace %s:\n%s", w, out)
		}
		if got := rootUnder(t, dir, w); len(got) != 1 || got[0] != 2 {
			t.Errorf("workspace %s: keys under root versions %v, want [2]", w, got)
		}
	}

	// A rotation whose rewrap fails for one workspace (a stored key that doesn't open): the others move, the run
	// fails naming it.
	saved := corruptKey(t, dir, broken)
	var stdout, stderr bytes.Buffer
	err := run(ctx, []string{"keys", "rotate-root"}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), string(broken)) || !strings.Contains(err.Error(), "--rewrap-only") {
		t.Fatalf("rotate-root with a broken workspace: %v\n%s", err, stdout.String())
	}
	for _, w := range []keywrap.WorkspaceID{own, other} {
		if got := rootUnder(t, dir, w); len(got) != 1 || got[0] != 3 {
			t.Errorf("workspace %s: keys under %v after the failed run, want [3]", w, got)
		}
	}
	// The failed run doesn't record a finished rewrap: the last one is still the rotation to version 2.
	if r, err := (state{dir: dir}).loadRootRewrapped(); err != nil || r == nil || r.Version != 2 {
		t.Fatalf("root-rewrapped.json after the failed run: %+v %v", r, err)
	}
	// Version 2 still wraps the broken workspace's keys: prune-root keeps it, whatever the retention.
	out = cli(t, "keys", "prune-root", "--backup-retention", "0")
	if !strings.Contains(out, "root key version 2: kept: ") || !strings.Contains(out, "stored keys of 1 workspaces") ||
		!strings.Contains(out, "root key version 1: no stored key") {
		t.Fatalf("prune-root during an unfinished rotation:\n%s", out)
	}
	// The cause fixed, --rewrap-only finishes without rotating again.
	restoreKey(t, dir, saved)
	out = cli(t, "keys", "rotate-root", "--rewrap-only")
	if strings.Contains(out, "new root key version") || !strings.Contains(out, "workspace "+string(broken)+": 2 keys rewrapped") {
		t.Fatalf("rotate-root --rewrap-only:\n%s", out)
	}
	if got := rootUnder(t, dir, broken); len(got) != 1 || got[0] != 3 {
		t.Fatalf("broken workspace after --rewrap-only: %v", got)
	}
	if r, err := (state{dir: dir}).loadRootRewrapped(); err != nil || r == nil || r.Version != 3 {
		t.Fatalf("root-rewrapped.json after --rewrap-only: %+v %v", r, err)
	}
}

// corruptKey replaces the stored wrapped data key of wsp with bytes that don't open, through the store (a rewrap onto
// the same root version), and returns what it replaced.
func corruptKey(t *testing.T, dir string, wsp keywrap.WorkspaceID) envelope.Material {
	t.Helper()
	ctx := context.Background()
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	m := keys.NewMaterial(h.db)
	x, err := m.Latest(ctx, wsp, keywrap.PurposeData)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Rewrap(ctx, wsp, x.Purpose, x.Version, x.Root, bytes.Repeat([]byte{7}, len(x.Wrapped)), x.Root); err != nil || !ok {
		t.Fatalf("corrupt: %v %v", ok, err)
	}
	return x
}

// restoreKey puts back what corruptKey replaced.
func restoreKey(t *testing.T, dir string, x envelope.Material) {
	t.Helper()
	ctx := context.Background()
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if ok, err := keys.NewMaterial(h.db).Rewrap(ctx, x.Workspace, x.Purpose, x.Version, x.Root, x.Wrapped, x.Root); err != nil || !ok {
		t.Fatalf("restore: %v %v", ok, err)
	}
}

// init -> rotate-root -> serve -> prune-root: the retention keeps the old version until no backup can need it, a dry
// run changes nothing, the prune retires it, and the gateway still serves on the keys afterwards.
func TestPruneRootRetiresOnlyWhatNothingNeeds(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	ctx := context.Background()
	initJSON(t, "--origin", "https://gw.test")
	cli(t, "keys", "rotate-root")
	serves := func() {
		t.Helper()
		g, err := assemble(ctx, serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		defer g.close()
		if _, _, err := g.hub.TrustBundle(ctx, g.cfg.Workspace); err != nil {
			t.Fatal(err)
		}
	}
	serves()
	keyring := filepath.Join(dir, "keyring.json")
	before, _ := os.ReadFile(keyring)

	var out, errb bytes.Buffer
	if err := run(ctx, []string{"keys", "prune-root"}, &out, &errb); err == nil || !strings.Contains(err.Error(), "--backup-retention") {
		t.Fatalf("prune-root without a retention: %v", err)
	}
	if got := cli(t, "keys", "prune-root", "--backup-retention", "30d"); !strings.Contains(got, "root key version 1: kept: a backup taken before") ||
		!strings.Contains(got, "nothing to retire") {
		t.Fatalf("prune-root within the retention:\n%s", got)
	}
	if got := cli(t, "keys", "prune-root", "--backup-retention", "0", "--dry-run"); !strings.Contains(got, "dry run: 1 versions would be retired") {
		t.Fatalf("prune-root --dry-run:\n%s", got)
	}
	if after, _ := os.ReadFile(keyring); !bytes.Equal(before, after) {
		t.Fatal("a prune that retired nothing changed the keyring")
	}
	got := cli(t, "keys", "prune-root", "--backup-retention", "0")
	if !strings.Contains(got, "root key version 1: no stored key") || !strings.Contains(got, "root key version 2: current; kept") ||
		!strings.Contains(got, "retired 1 root key versions") {
		t.Fatalf("prune-root:\n%s", got)
	}
	kr, err := localfile.New(keyring)
	if err != nil {
		t.Fatal(err)
	}
	if h := kr.History(keywrap.WorkspaceDeployment, keywrap.PurposeRoot); len(h) != 1 || h[0].Ref.Version != 2 {
		t.Fatalf("root versions left: %+v", h)
	}
	// A command that died before this release removed such files left one with the retired version in it.
	leftover := keyring + ".00112233aabb.tmp"
	if err := os.WriteFile(leftover, before, 0o600); err != nil { // #nosec G703 -- a test temp dir
		t.Fatal(err)
	}
	cli(t, "keys", "prune-root", "--backup-retention", "0", "--dry-run")
	if _, err := os.Stat(leftover); err != nil {
		t.Fatalf("a dry run removed a file: %v", err)
	}
	if got := cli(t, "keys", "prune-root", "--backup-retention", "0"); !strings.Contains(got, "nothing to retire") {
		t.Fatalf("second prune-root:\n%s", got)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatalf("a retired version is still beside the keyring: %v", err)
	}
	serves()
}

func TestPlanRootPrune(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v := func(n uint32, created time.Time) localfile.Version {
		return localfile.Version{Ref: keywrap.KeyRef{Backend: localfile.Backend, Workspace: keywrap.WorkspaceDeployment,
			Purpose: keywrap.PurposeRoot, KeyID: "key_root", Version: n}, Created: created}
	}
	ref := func(n int) string {
		return `{"backend":"localfile","key_id":"key_root","version":` + string(rune('0'+n)) + `}`
	}
	hist := []localfile.Version{v(1, t0), v(2, t0.AddDate(0, 1, 0)), v(3, t0.AddDate(0, 2, 0)), v(4, t0.AddDate(0, 6, 0))}
	usage := []store.RootKeyUse{{Workspace: "wsp_a", RootRef: ref(2), Keys: 3}, {Workspace: "wsp_b", RootRef: ref(4), Keys: 5}}
	now := t0.AddDate(0, 6, 10)
	rewrapped := &rootRewrapped{Version: 4, At: t0.AddDate(0, 6, 0).Add(time.Hour)}
	plan, err := planRootPrune(hist, usage, rewrapped, 30*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	// 1 and 3: unused, but the last rewrap confirmed only 10 days ago that every key had moved off them, within the
	// 30 days: kept. 2: still wraps keys: kept. 4: current: kept.
	type decision struct {
		retire bool
		why    string
	}
	want := []decision{{false, "kept: a backup taken before 2026-07-01T01:00:00Z"}, {false, "kept: 3 stored keys of 1 workspaces"}, {false, "kept: a backup taken before 2026-07-01T01:00:00Z"}, {false, "current"}}
	check := func(plan []rootPruneDecision) {
		t.Helper()
		if len(plan) != len(want) {
			t.Fatalf("plan %+v", plan)
		}
		for i, d := range plan {
			if d.version != uint32(i+1) || d.retire != want[i].retire || !strings.HasPrefix(d.why, want[i].why) {
				t.Errorf("version %d: %+v, want %+v", i+1, d, want[i])
			}
		}
	}
	check(plan)
	// The retention passed: 1 and 3 retired.
	plan, err = planRootPrune(hist, usage, rewrapped, 30*24*time.Hour, now.AddDate(0, 0, 21))
	if err != nil {
		t.Fatal(err)
	}
	want[0], want[2] = decision{true, "no stored key"}, decision{true, "no stored key"}
	check(plan)
	// A key under a root version the keyring no longer holds can't be opened: refuse to plan.
	if _, err := planRootPrune(hist[1:], []store.RootKeyUse{{Workspace: "wsp_a", RootRef: ref(1), Keys: 1}}, rewrapped, 0, now); err == nil {
		t.Fatal("a key under a retired root version was not reported")
	}

	// The retention counts from when every key was last confirmed moved, not from the rotation: version 3 replaced
	// months ago, but a workspace's rewrap only finished (--rewrap-only) 10 days ago, so a backup taken since may hold
	// keys under it.
	late := &rootRewrapped{Version: 4, At: now.AddDate(0, 0, -10)}
	plan, err = planRootPrune(hist, nil, late, 30*24*time.Hour, late.At.AddDate(0, 0, 25))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range plan[:3] {
		if d.retire || !strings.HasPrefix(d.why, "kept: a backup taken before "+late.At.Format(time.RFC3339)) {
			t.Errorf("version %d with a late rewrap: %+v", d.version, d)
		}
	}
	// No confirmation at all (a restored state directory), or one older than the version: kept, whatever the retention.
	for _, r := range []*rootRewrapped{nil, {Version: 3, At: t0}} {
		plan, err = planRootPrune(hist, nil, r, 0, now)
		if err != nil {
			t.Fatal(err)
		}
		if d := plan[2]; d.retire || !strings.Contains(d.why, "--rewrap-only") {
			t.Errorf("version 3 with confirmation %+v: %+v", r, d)
		}
		if r != nil && !plan[0].retire {
			t.Errorf("version 1 with confirmation %+v: %+v", r, plan[0])
		}
	}
	for _, s := range []string{"30d", "720h", "0"} {
		if d, err := parseRetention(s); err != nil || (s != "0" && d != 720*time.Hour) {
			t.Errorf("parseRetention(%q) = %v, %v", s, d, err)
		}
	}
	for _, s := range []string{"-1h", "d", "x", "1.5d"} {
		if _, err := parseRetention(s); err == nil {
			t.Errorf("parseRetention(%q) accepted", s)
		}
	}
}

// The commands that change the keyring offline wait for its writer lock: a rotate-root started while another holds it
// doesn't write, says it waits, and gives up when its context ends.
func TestKeyringWritersTakeTheLock(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	keyring := filepath.Join(dir, "keyring.json")
	unlock, err := localfile.Lock(context.Background(), keyring, nil)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(keyring)
	for _, args := range [][]string{
		{"keys", "rotate-root"},
		{"keys", "prune-root", "--backup-retention", "0"},
		{"identity", "rotate", "--yes"},
		{"init", "--origin", "https://gw.test"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		var out, errb bytes.Buffer
		err := run(ctx, args, &out, &errb)
		cancel()
		if err == nil || !strings.Contains(errb.String(), "waiting for another command that changes the keyring") {
			t.Errorf("%v while the keyring is locked: %v\n%s", args, err, errb.String())
		}
	}
	if after, _ := os.ReadFile(keyring); !bytes.Equal(before, after) {
		t.Fatal("a writer changed the keyring without its lock")
	}
	unlock()
	if out := cli(t, "keys", "rotate-root"); !strings.Contains(out, "new root key version 2") {
		t.Fatalf("rotate-root after the lock was released:\n%s", out)
	}
}
