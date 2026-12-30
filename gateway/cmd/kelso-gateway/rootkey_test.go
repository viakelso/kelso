package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// TestInitKeepsWorkspaceKeysWrappedAndRotateRootRewraps (ADR-0046): after init the keyring holds the deployment's
// keys (identity, root) and none of the workspace's, which the database keeps wrapped by the root key; keys
// rotate-root moves every one of them to a new root version, and the gateway still serves on them.
func TestInitKeepsWorkspaceKeysWrappedAndRotateRootRewraps(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	r := initJSON(t, "--origin", "https://gw.test")
	ctx := context.Background()

	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	wsp := keywrap.WorkspaceID(r.Workspace)
	if v := h.kr.Versions(wsp, keywrap.PurposeData); len(v) != 0 {
		t.Fatalf("the keyring holds the workspace's data key: %v", v)
	}
	v1, err := rootkey.FromKeyring(h.kr).Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	env := envelope.New(rootkey.FromKeyring(h.kr), keysMaterial(h))
	if got, err := env.RootVersions(ctx, wsp); err != nil || len(got) != 1 || got[0] != v1 {
		t.Fatalf("the workspace's keys are under %v, %v; want only %v", got, err, v1)
	}
	h.close()

	out := cli(t, "keys", "rotate-root")
	if !strings.Contains(out, "new root key version 2") || !strings.Contains(out, "keys rewrapped, 0 already current") {
		t.Fatalf("keys rotate-root:\n%s", out)
	}
	if out := cli(t, "keys", "rotate-root", "--rewrap-only"); !strings.Contains(out, " 0 keys rewrapped") {
		t.Fatalf("keys rotate-root --rewrap-only after a full run:\n%s", out)
	}
	h, err = openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := rootkey.FromKeyring(h.kr).Current(ctx)
	env = envelope.New(rootkey.FromKeyring(h.kr), keysMaterial(h))
	if got, err := env.RootVersions(ctx, wsp); err != nil || len(got) != 1 || got[0] != v2 || v2 == v1 {
		t.Fatalf("after rotate-root the keys are under %v, %v; want only %v", got, err, v2)
	}
	h.close()
	// The gateway starts and signs on the rewrapped keys.
	g, err := assemble(ctx, serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	if _, _, err := g.hub.TrustBundle(ctx, g.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
}

func keysMaterial(h *host) envelope.Store { return keys.NewMaterial(h.db) }

// TestStateFromAnOlderReleaseIsRefused (ADR-0046 Migration): a state directory bootstrapped before workspace keys
// moved to the database (its keyring holds the workspace's keys, and no root key) is refused with the same clear
// message by serve, init, and the commands that open the host, and none of them adds a root key that would let serve
// start on it and then fail on every key.
func TestStateFromAnOlderReleaseIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		age  func(t *testing.T, dir string, wsp keywrap.WorkspaceID)
	}{
		{"workspace keys in the keyring", func(t *testing.T, dir string, wsp keywrap.WorkspaceID) {
			kr, err := localfile.New(filepath.Join(dir, "keyring.json"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kr.Rotate(ctx, wsp, keywrap.PurposeData); err != nil {
				t.Fatal(err)
			}
		}},
		{"no root key", func(t *testing.T, dir string, _ keywrap.WorkspaceID) {
			p := filepath.Join(dir, "keyring.json")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var f map[string]any
			if err := json.Unmarshal(b, &f); err != nil {
				t.Fatal(err)
			}
			var kept []any
			for _, k := range f["keys"].([]any) {
				if k.(map[string]any)["purpose"] != string(keywrap.PurposeRoot) {
					kept = append(kept, k)
				}
			}
			f["keys"] = kept
			if b, err = json.Marshal(f); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testkit.NewDB(t, migrations.FS)
			dir := filepath.Join(t.TempDir(), "state")
			t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
			t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
			t.Setenv("KELSO_STATE_DIR", dir)
			r := initJSON(t, "--origin", "https://gw.test")
			tc.age(t, dir, keywrap.WorkspaceID(r.Workspace))
			before, err := os.ReadFile(filepath.Join(dir, "keyring.json"))
			if err != nil {
				t.Fatal(err)
			}
			refused := func(what string, err error) {
				t.Helper()
				if err == nil || !strings.Contains(err.Error(), "wipe and redeploy") {
					t.Fatalf("%s on an older state directory = %v; want it refused", what, err)
				}
			}
			var out bytes.Buffer
			refused("init", run(ctx, []string{"init", "--origin", "https://gw.test"}, &out, &out))
			refused("keys rotate-root", run(ctx, []string{"keys", "rotate-root"}, &out, &out))
			_, err = assemble(ctx, serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.DiscardHandler))
			refused("serve", err)
			if after, _ := os.ReadFile(filepath.Join(dir, "keyring.json")); !bytes.Equal(before, after) {
				t.Fatal("a refused command changed the keyring")
			}
		})
	}
}
