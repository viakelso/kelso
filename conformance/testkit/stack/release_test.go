package stack_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The dev stack (conformance/cmd/kelso-dev) is test-only: it exists only with the kelso_e2e build tag, and no
// release binary links any conformance package. These tests prove both of the build as the release makes it: no
// build tags, the commands Makefile build/dist and scripts/dist.sh name.

// releaseBinaries are the packages a release builds (Makefile build and dist, scripts/dist.sh).
var releaseBinaries = []struct{ module, pkg string }{
	{"gateway", "./cmd/kelso-gateway"},
	{"broker", "./cmd/kelso-broker"},
	{"cli", "./cmd/kelso"},
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.work above the test")
		}
		dir = parent
	}
}

// goList runs go list in dir without build tags (GOFLAGS cleared, so a -tags there can't leak in).
func goList(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", append([]string{"list"}, args...)...) //nolint:gosec // G204: the test's own arguments
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), &listError{err: err, stderr: stderr.String()}
	}
	return string(out), nil
}

type listError struct {
	err    error
	stderr string
}

func (e *listError) Error() string { return e.err.Error() + ": " + e.stderr }

func TestDevStackExistsOnlyWithTheE2ETag(t *testing.T) {
	root := repoRoot(t)
	conf := filepath.Join(root, "conformance")
	// -e: without the tag the package is an error (build constraints exclude all Go files); its files are still listed.
	out, err := goList(t, conf, "-e", "-f", "{{len .GoFiles}} {{.IgnoredGoFiles}}", "./cmd/kelso-dev")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "0 ") || !strings.Contains(out, "main.go") {
		t.Errorf("without kelso_e2e, cmd/kelso-dev has Go files to build: %q", out)
	}
	out, err = goList(t, conf, "-tags", "kelso_e2e", "-f", "{{len .GoFiles}}", "./cmd/kelso-dev")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) == "0" {
		t.Error("with kelso_e2e, cmd/kelso-dev has no Go files: the test above proves nothing")
	}
}

func TestReleaseBinariesLinkNoConformancePackage(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the release binaries' dependencies")
	}
	root := repoRoot(t)
	for _, b := range releaseBinaries {
		out, err := goList(t, filepath.Join(root, b.module), "-deps", b.pkg)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "viakelso.com/kelso/"+b.module) {
			t.Fatalf("%s %s: the dependency list does not name the binary's own module:\n%s", b.module, b.pkg, out)
		}
		for line := range strings.SplitSeq(out, "\n") {
			if strings.HasPrefix(line, "viakelso.com/kelso/conformance") {
				t.Errorf("%s %s links %s", b.module, b.pkg, line)
			}
		}
	}
}

func TestReleaseRecipesBuildNoTestCode(t *testing.T) {
	root := repoRoot(t)
	mk, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	dist, err := os.ReadFile(filepath.Join(root, "scripts", "dist.sh"))
	if err != nil {
		t.Fatal(err)
	}
	recipes := map[string]string{"scripts/dist.sh": string(dist)}
	for _, target := range []string{"build", "dist"} {
		m := regexp.MustCompile(`(?m)^` + target + `:.*\n((?:\t.*\n)*)`).FindSubmatch(mk)
		if m == nil {
			t.Fatalf("Makefile has no %s target", target)
		}
		recipes["Makefile "+target] = string(m[1])
	}
	for name, body := range recipes {
		if !strings.Contains(body, "go build") && !strings.Contains(body, "dist.sh") {
			t.Errorf("%s builds nothing: the check below proves nothing", name)
		}
		for _, bad := range []string{"kelso_e2e", "kelso-dev", "conformance", "-tags"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s mentions %q", name, bad)
			}
		}
	}
}
