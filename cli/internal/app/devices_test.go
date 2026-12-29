package app

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
)

func TestLoginSaysWhatWasGranted(t *testing.T) {
	h := newHarness(t)
	r := h.run("login", "--gateway", h.g.URL(), "--scope", "ops:read ops:write audit:read")
	if r.code != 0 || !strings.Contains(r.err, "Granted: ops:read ops:write") || !strings.Contains(r.err, "Not granted: audit:read") {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

func TestDevicesListAndRevoke(t *testing.T) {
	h := newHarness(t)
	dev := "dev_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	h.g.SignedIn = []gen.SignedInDevice{
		{Id: dev, Kind: gen.SignedInDeviceKindDevice, Name: "laptop", Level: gen.Standard, Scopes: []string{"ops:read"}, CreatedAt: time.Now()},
		{Id: "agt_cccccccccccccccccccccccccc", Kind: gen.SignedInDeviceKindAgent, Name: "triage", Parent: &dev, Level: gen.Standard, Scopes: []string{"ops:read"}, CreatedAt: time.Now()},
	}
	h.login()
	if r := h.run("devices", "list"); r.code != 4 || !strings.Contains(r.err, "insufficient_scope") {
		t.Fatalf("without the top level: %d %s", r.code, r.err)
	}
	h.loginAdmin()
	r := h.run("devices", "list")
	if r.code != 0 || !strings.Contains(r.out, "laptop") || !strings.Contains(r.out, "triage") {
		t.Fatalf("list: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("devices", "revoke", dev); r.code != 0 || len(h.g.SignedIn) != 0 {
		t.Fatalf("revoke: %d %s (left %d)", r.code, r.err, len(h.g.SignedIn))
	}
	if r := h.run("devices", "revoke", dev); r.code == 0 {
		t.Fatal("revoked twice")
	}
}

func loginFileFor(t *testing.T, h *harness, identity string, refresh map[string]string) string {
	t.Helper()
	k, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	der, err := k.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	f := map[string]any{"format": agentLoginFormat, "gateway": h.g.URL(), "agent": map[string]string{"id": "agt_dddddddddddddddddddddddddd", "name": "triage"},
		"key": base64.RawURLEncoding.EncodeToString(der), "refresh_tokens": refresh, "scopes": []string{"ops:read"},
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	if identity != "" {
		f["gateway_identity"] = identity
	}
	b, _ := json.Marshal(f)
	p := filepath.Join(t.TempDir(), "login.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAgentImport(t *testing.T) {
	h := newHarness(t)
	file := loginFileFor(t, h, h.g.Fingerprint(), map[string]string{"/v1": "kelso_rt_api", "/mcp": "kelso_rt_mcp"})
	out := filepath.Join(t.TempDir(), "agent")
	r := h.run("agent", "import", file, "--out", out)
	if r.code != 0 || !strings.Contains(r.err, "Delete "+file) {
		t.Fatalf("import: %d %s", r.code, r.err)
	}
	st := config.Store{Dir: out}
	cfg, err := st.Load()
	if err != nil || cfg.GatewayIdentity != h.g.Fingerprint() || cfg.Gateway == "" {
		t.Fatalf("%+v %v", cfg, err)
	}
	toks, err := st.Tokens().Load(t.Context())
	if err != nil || toks.Refresh != "kelso_rt_api" || toks.Exchanged[kelso.ResourceMCP] != "kelso_rt_mcp" {
		t.Fatalf("%+v %v", toks, err)
	}
	if _, err := (config.FileKeystore{S: st}).Load(); err != nil {
		t.Fatalf("key: %v", err)
	}
	// Not twice into the same directory.
	if r := h.run("agent", "import", file, "--out", out); r.code == 0 {
		t.Fatal("imported over a login")
	}
	// A file without an identity needs one from the flag or this CLI's pin; one that disagrees is refused.
	bare := loginFileFor(t, h, "", map[string]string{"/mcp": "kelso_rt_mcp"})
	if r := h.run("agent", "import", bare, "--out", filepath.Join(t.TempDir(), "a")); r.code != 2 {
		t.Fatalf("no identity: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "import", bare, "--out", filepath.Join(t.TempDir(), "b"), "--gateway-identity", h.g.Fingerprint()); r.code != 0 {
		t.Fatalf("identity from the flag: %d %s", r.code, r.err)
	}
	other := "kelso-gw:" + strings.Repeat("a", 52)
	if r := h.run("agent", "import", file, "--out", filepath.Join(t.TempDir(), "c"), "--gateway-identity", other); r.code != 4 || !strings.Contains(r.err, "differs") {
		t.Fatalf("mismatch: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "import", writeFile(t, "x.json", `{"format":"other"}`), "--out", filepath.Join(t.TempDir(), "d")); r.code != 2 {
		t.Fatalf("wrong format: %d %s", r.code, r.err)
	}
}

// TestAgentImportWarnsOfAReadableFile: the login file holds a key and tokens, so one that other users of the host
// can read is imported with a warning.
func TestAgentImportWarnsOfAReadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits")
	}
	h := newHarness(t)
	file := loginFileFor(t, h, h.g.Fingerprint(), map[string]string{"/mcp": "kelso_rt_mcp"})
	for mode, warns := range map[os.FileMode]bool{0o600: false, 0o640: true, 0o604: true} {
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
		r := h.run("agent", "import", file, "--out", filepath.Join(t.TempDir(), "agent"))
		if r.code != 0 || strings.Contains(r.err, "other users") != warns {
			t.Errorf("%o: %d %s", mode, r.code, r.err)
		}
	}
}
