package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/scripts/release/buildtool/release"
)

// tinyRelease writes a release tree with one file and its manifest.
func tinyRelease(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "compose"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "compose", "compose.yaml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &release.Manifest{Version: "v0.2.0", Source: release.Source{URI: "git+https://github.com/viakelso/kelso",
		Commit: strings.Repeat("a", 40)}, Epoch: 1, Builder: "urn:kelso:release-builder:local",
		Files: []release.File{{Name: "compose.yaml", OS: "any", Arch: "any", SHA256: release.SHA256Hex([]byte(content)), Path: "compose/compose.yaml"}}}
	if err := os.WriteFile(filepath.Join(dir, release.ManifestName), m.Marshal(), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunExitCodes(t *testing.T) {
	a := tinyRelease(t, "services: {}\n")
	b := tinyRelease(t, "services: {}\n")
	c := tinyRelease(t, "services: {x: 1}\n")
	tampered := tinyRelease(t, "services: {}\n")
	if err := os.WriteFile(filepath.Join(tampered, "compose", "compose.yaml"), []byte("services: {}\n#"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"check", a}, 0, "every artefact matches"},
		{[]string{"check", tampered}, 1, "FAIL compose/compose.yaml"},
		{[]string{"compare", a, b}, 0, "every digest equal (1)"},
		{[]string{"compare", a, c}, 1, "DIFFERS compose/compose.yaml"},
		{[]string{"compare", a, tampered}, 1, "rebuilt: compose/compose.yaml"},
		{[]string{"check", t.TempDir()}, 1, ""},
		{[]string{"compare", a}, 2, ""},
		{[]string{"nope"}, 2, ""},
		{nil, 2, ""},
		{[]string{"fetch-base", "-cache", t.TempDir(), "gcr.io/distroless/static:nonroot"}, 1, ""},
	} {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), tc.args, &stdout, &stderr)
		if code != tc.code || !strings.Contains(stdout.String(), tc.out) {
			t.Errorf("%q: exit %d, want %d; stdout %q stderr %q", tc.args, code, tc.code, stdout.String(), stderr.String())
		}
	}
}
