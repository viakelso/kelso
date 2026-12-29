package api

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestGeneratedUpToDate regenerates the client from the OpenAPI document with the pinned oapi-codegen (built into
// .bin by `make tools`) and compares it with the committed file. `make generate` (gen-sdk)
// regenerates it; this test catches a stale file in a plain `go test` too.
func TestGeneratedUpToDate(t *testing.T) {
	tool, err := filepath.Abs("../../../.bin/oapi-codegen")
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := filepath.Abs("../../../api/openapi/kelso.v1.yaml")
	if testing.Short() {
		t.Skip("-short: not regenerating")
	}
	if _, err := os.Stat(tool); err != nil {
		t.Fatal("oapi-codegen not built; run `make tools` (make check does), or go test -short")
	}
	if _, err := os.Stat(spec); err != nil {
		t.Skip("not in the kelso repository")
	}
	dir := t.TempDir()
	for _, c := range []struct{ config, output string }{
		{"oapi-codegen.models.yaml", "types.gen.go"},
		{"oapi-codegen.client.yaml", "client.gen.go"},
	} {
		cfg, err := os.ReadFile(c.config)
		if err != nil {
			t.Fatal(err)
		}
		cfg = bytes.ReplaceAll(cfg, []byte("output: "+c.output), []byte("output: "+filepath.Join(dir, c.output)))
		if err := os.WriteFile(filepath.Join(dir, "cfg.yaml"), cfg, 0o600); err != nil { //nolint:gosec // G703: dir is t.TempDir()
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), tool, "-config", filepath.Join(dir, "cfg.yaml"), spec) //nolint:gosec // G204: fixed tool path in the repository
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("oapi-codegen %s: %v\n%s", c.config, err, out)
		}
		want, err := os.ReadFile(filepath.Join(dir, c.output))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(c.output)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s is stale: run `go generate ./...` in sdk/go", c.output)
		}
	}
}
