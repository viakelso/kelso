// Package testkit holds shared test helpers: canary secrets (subpackage canary), a Postgres schema per test with the
// migrations applied (NewDB), a fixed clock (Clock) and golden files (Golden, GoldenJSON).
package testkit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// EnvUpdateGolden, when "1", makes Golden write the files instead of comparing (KELSO_UPDATE_GOLDEN=1 go test ./...).
// An environment variable rather than a flag, so `go test ./... ` works across packages that don't import testkit.
const EnvUpdateGolden = "KELSO_UPDATE_GOLDEN"

// Golden compares got with testdata/<name>.golden, or writes it when KELSO_UPDATE_GOLDEN=1. Golden files never
// contain canary secrets: a canary in got fails the test either way.
func Golden(t testing.TB, name string, got []byte) {
	t.Helper()
	canary.AssertAbsent(t, "golden "+name, got)
	path := filepath.Join("testdata", name+".golden")
	if os.Getenv(EnvUpdateGolden) == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // test-controlled path under testdata
	if err != nil {
		t.Fatalf("golden %s: %v (run with %s=1 to create it)", path, err, EnvUpdateGolden)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden %s differs (run with %s=1 to update)\n--- want\n%s\n--- got\n%s", path, EnvUpdateGolden, want, got)
	}
}

// GoldenJSON marshals v with sorted keys and two-space indentation and compares it like Golden.
func GoldenJSON(t testing.TB, name string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var norm any
	if err := json.Unmarshal(b, &norm); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(norm); err != nil {
		t.Fatal(err)
	}
	Golden(t, name, buf.Bytes())
}
