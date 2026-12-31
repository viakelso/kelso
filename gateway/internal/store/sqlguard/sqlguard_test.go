package sqlguard_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"viakelso.com/kelso/gateway/internal/store/sqlguard"
)

// Fixtures: SQL imports (also from a test file only), pgx, constructing Queries outside the store, and clean code;
// the store and the test harness may import drivers.
func TestAnalyzer(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), sqlguard.Analyzer,
		"sqlimport", "sqltest", "pgximport",
		"viakelso.com/kelso/gateway/internal/construct", "viakelso.com/kelso/gateway/internal/clean",
		"viakelso.com/kelso/gateway/internal/viatestkit",
		"viakelso.com/kelso/gateway/internal/identityuse", "viakelso.com/kelso/gateway/internal/authn",
		"viakelso.com/kelso/gateway/internal/store", "viakelso.com/kelso/conformance/testkit")
}

func TestExempt(t *testing.T) {
	for path, want := range map[string]bool{
		"viakelso.com/kelso/gateway/internal/store":              true,
		"viakelso.com/kelso/gateway/internal/store_test":         true,
		"viakelso.com/kelso/gateway/internal/store/sqlguard":     true,
		"viakelso.com/kelso/gateway/internal/storefront":         false,
		"viakelso.com/kelso/gateway/internal/keys":               false,
		"viakelso.com/kelso/conformance/testkit":                 true,
		"viakelso.com/kelso/conformance/testkit/canary":          true,
		"viakelso.com/kelso/conformance/fakes":                   false,
		"evil.example/viakelso.com/kelso/gateway/internal/store": false,
	} {
		if got := sqlguard.Exempt(path); got != want {
			t.Errorf("Exempt(%q) = %v, want %v", path, got, want)
		}
	}
}

// The repository itself is clean: the analyzer finds nothing in any package of any workspace module, tests
// included. This is the gate that runs in `make check`.
//
// The analyzer runs as a vet tool in a separate process (go build cmd/sqlguard, then go vet -vettool per module),
// not through go/packages inside this test: go/packages type-checks packages concurrently, and under -race that trips a
// data race inside go/types (x/tools v0.53.0, Go 1.27.4) that makes this test flaky. The subprocess is built without
// the race detector, and go vet is the driver the analyzer is meant for.
func TestWorkspaceIsClean(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the vet tool and vets the whole workspace")
	}
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.work")); err != nil {
		t.Fatalf("workspace root not found at %s: %v", root, err)
	}
	tool := buildTool(t, root)

	// The tool reports: a throwaway module outside the workspace that imports database/sql fails vet.
	bad := t.TempDir()
	writeFile(t, filepath.Join(bad, "go.mod"), "module example.test/bad\n\ngo 1.27.0\n")
	writeFile(t, filepath.Join(bad, "bad.go"), "package bad\n\nimport _ \"database/sql\"\n")
	out, err := vet(t.Context(), root, bad, tool, "GOWORK=off")
	if err == nil || !strings.Contains(string(out), "import of database/sql outside gateway/internal/store") {
		t.Fatalf("the vet tool didn't flag database/sql: %v\n%s", err, out)
	}

	for _, m := range []string{"api", "pkg", "broker", "gateway", "screen", "connectors", "cli", "sdk/go", "conformance"} {
		if out, err := vet(t.Context(), root, filepath.Join(root, m), tool); err != nil {
			t.Errorf("sqlguard in %s: %v\n%s", m, err, out)
		}
	}
}

// buildTool builds cmd/sqlguard into a temporary directory, without the race detector.
func buildTool(t *testing.T, root string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "sqlguard")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./internal/store/sqlguard/cmd/sqlguard") //nolint:gosec // G204: fixed go command, output path from t.TempDir
	cmd.Dir = filepath.Join(root, "gateway")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build sqlguard: %v\n%s", err, out)
	}
	return bin
}

// vet runs the tool through scripts/vet.sh, so that a finding names this checkout's file.
func vet(ctx context.Context, root, dir, tool string, env ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, filepath.Join(root, "scripts", "vet.sh"), "-vettool="+tool, "./...") //nolint:gosec // G204: a fixed script of this repository; tool is the binary this test built
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	return cmd.CombinedOutput()
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
