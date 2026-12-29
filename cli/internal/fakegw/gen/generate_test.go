package gen

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestGeneratedUpToDate regenerates the fake gateway's server interfaces from the OpenAPI document with the pinned
// oapi-codegen (built into .bin by `make tools`) and compares them with the committed file. `make generate`
// (gen-sdk) regenerates them; this test catches a stale file in a plain `go test` too.
func TestGeneratedUpToDate(t *testing.T) {
	tool, err := filepath.Abs("../../../../.bin/oapi-codegen")
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := filepath.Abs("../../../../api/openapi/kelso.v1.yaml")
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
	cfg, err := os.ReadFile("oapi-codegen.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg = bytes.ReplaceAll(cfg, []byte("output: api.gen.go"), []byte("output: "+filepath.Join(dir, "api.gen.go")))
	if err := os.WriteFile(filepath.Join(dir, "cfg.yaml"), cfg, 0o600); err != nil { //nolint:gosec // G703: dir is t.TempDir()
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), tool, "-config", filepath.Join(dir, "cfg.yaml"), spec) //nolint:gosec // G204: fixed tool path in the repository
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("oapi-codegen: %v\n%s", err, out)
	}
	want, err := os.ReadFile(filepath.Join(dir, "api.gen.go"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("api.gen.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("api.gen.go is stale: run `go generate ./...` in cli/internal/fakegw/gen")
	}
}
