package release

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestGoEnvFileCannotChangeTheBuild: with scripts/release/build-goenv.sh sourced, as build.sh does, a builder's go
// env file that sets GOEXPERIMENT and GOFIPS140 (and an empty GOEXPERIMENT in the environment, which the go command
// treats as unset) doesn't change the binary. The control build without it shows the file would change it.
func TestGoEnvFileCannotChangeTheBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program three times")
	}
	goenvScript, err := filepath.Abs(filepath.Join("..", "..", "build-goenv.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(goenvScript); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o750); err != nil {
		t.Fatal(err)
	}
	for n, c := range map[string]string{
		"go.mod":  "module example.test/goenv\n\ngo 1.22\n",
		"main.go": "package main\n\nimport \"crypto/sha256\"\n\nfunc main() { println(sha256.Sum256(nil)[0]) }\n",
	} {
		if err := os.WriteFile(filepath.Join(src, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	envFile := filepath.Join(dir, "go.env")
	if err := os.WriteFile(envFile, []byte("GOEXPERIMENT=nogreenteagc\nGOFIPS140=latest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(name string, sourced bool, goenv string) string {
		out := filepath.Join(dir, name)
		script := ""
		if sourced {
			script = ". \"$1\" && "
		}
		script += "GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o \"$2\" ."
		cmd := exec.Command("bash", "-c", script, "bash", goenvScript, out) //nolint:gosec // G204: the test's own script
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GOENV="+goenv, "GOEXPERIMENT=", "GOFIPS140=", "GOWORK=off", "GOFLAGS=",
			"CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(data)
		return hex.EncodeToString(s[:])
	}
	clean := build("clean", true, "off")
	withFile := build("with-file", true, envFile)
	control := build("control", false, envFile)
	if control == clean {
		t.Fatal("control: the env file doesn't change an unpinned build, so this test proves nothing")
	}
	if withFile != clean {
		t.Fatalf("the builder's go env file changed the release build: %s, clean %s", withFile, clean)
	}
}
