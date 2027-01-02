package hostenv

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func env(m map[string]string) (func(string) string, func(string, string) error) {
	return func(k string) string { return m[k] }, func(k, v string) error { m[k] = v; return nil }
}

func private(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // G302: a private test directory
		t.Fatal(err)
	}
	return d
}

func TestLoad(t *testing.T) {
	dir := private(t)
	if err := os.WriteFile(filepath.Join(dir, "gateway.env"), []byte(
		"# written by install.sh\nKELSO_STATE_DIR='/srv/kelso/gateway'\nKELSO_LISTEN='100.64.0.7:8443'\nPATH='/evil'\n\nKELSO_ORIGIN=https://k.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{DirVar: dir, "KELSO_LISTEN": ":9999"}
	getenv, setenv := env(m)
	f, err := Load("gateway.env", getenv, setenv)
	if err != nil || f.Path != filepath.Join(dir, "gateway.env") {
		t.Fatalf("%+v %v", f, err)
	}
	if m["KELSO_STATE_DIR"] != "/srv/kelso/gateway" || m["KELSO_ORIGIN"] != "https://k.example" {
		t.Fatalf("env %v", m)
	}
	if m["KELSO_LISTEN"] != ":9999" || m["PATH"] != "" {
		t.Fatalf("a set or non-KELSO variable was overwritten: %v", m)
	}
	if f, err := Load("broker.env", getenv, setenv); f.Path != "" || err != nil {
		t.Fatalf("no broker.env: %+v %v", f, err)
	}
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		_ = os.Chmod(filepath.Join(dir, "gateway.env"), 0o000)
		if _, err := Load("gateway.env", getenv, setenv); err == nil || !strings.Contains(err.Error(), "gateway.env") {
			t.Fatalf("unreadable in the named directory must be an error: %v", err)
		}
	}
}

// TestLoadRefusesUntrustedFiles: a directory or file others can write, or a link to one, is refused, since the
// file decides which state a (possibly root) host command uses.
func TestLoadRefusesUntrustedFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	write := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte("KELSO_BROKER_HOME='/srv/b'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	load := func(dir string) error {
		getenv, setenv := env(map[string]string{DirVar: dir})
		_, err := Load("broker.env", getenv, setenv)
		return err
	}
	t.Run("group-writable directory", func(t *testing.T) {
		d := private(t)
		write(t, filepath.Join(d, "broker.env"), 0o600)
		_ = os.Chmod(d, 0o770) //nolint:gosec // G302: the untrusted mode under test
		if err := load(d); err == nil || !strings.Contains(err.Error(), "writable by its group or others") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("world-writable file", func(t *testing.T) {
		d := private(t)
		write(t, filepath.Join(d, "broker.env"), 0o606)
		if err := load(d); err == nil || !strings.Contains(err.Error(), "writable") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("link to a file in a writable directory", func(t *testing.T) {
		d, other := private(t), private(t)
		write(t, filepath.Join(other, "broker.env"), 0o600)
		_ = os.Chmod(other, 0o777) //nolint:gosec // G302: the untrusted mode under test
		if err := os.Symlink(filepath.Join(other, "broker.env"), filepath.Join(d, "broker.env")); err != nil {
			t.Fatal(err)
		}
		if err := load(d); err == nil || !strings.Contains(err.Error(), "writable") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("link to a trusted file", func(t *testing.T) {
		d, other := private(t), private(t)
		write(t, filepath.Join(other, "broker.env"), 0o640)
		if err := os.Symlink(filepath.Join(other, "broker.env"), filepath.Join(d, "broker.env")); err != nil {
			t.Fatal(err)
		}
		if err := load(d); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("link to a directory", func(t *testing.T) {
		d, other := private(t), private(t)
		if err := os.Symlink(other, filepath.Join(d, "broker.env")); err != nil {
			t.Fatal(err)
		}
		if err := load(d); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("%v", err)
		}
	})
}

func TestParse(t *testing.T) {
	got, err := Parse([]byte(strings.Join([]string{
		`KELSO_A='/srv/a b'`,
		`KELSO_B="/srv/b"`,
		`export KELSO_C=/srv/c`,
		`KELSO_D="say \"hi\" \\ \$x"`,
		`; a systemd comment`,
		`KELSO_E = spaced `,
		`KELSO_F=/srv/#f`,
		`KELSO_G="/srv/g # not a comment"`,
	}, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"KELSO_A": "/srv/a b", "KELSO_B": "/srv/b", "KELSO_C": "/srv/c", "KELSO_D": `say "hi" \ $x`, "KELSO_E": "spaced", "KELSO_F": "/srv/#f", "KELSO_G": "/srv/g # not a comment"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestParseRefusesMalformedLines(t *testing.T) {
	for _, in := range []string{"KELSO_X='a", "not a line", "kelso_x=1", "=1", "KELSO_X='a'b'", `KELSO_X="a`, `KELSO_X="$HOME/x"`,
		`KELSO_X="a"b`, `KELSO_X=a\`, `KELSO_X=$HOME`, `KELSO_X=a"b"`, `KELSO_X="a\nb"`, "KELSO_X=/srv/x # the state", "KELSO_X=/srv/x\t# the state", "KELSO_X='/srv/x' # the state"} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
}

// TestLoadPassesOverASharedInstallItCantRead: on a host with a root install, another user's command doesn't fail
// on /etc/kelso; it notes the file and goes on without it.
func TestLoadPassesOverASharedInstallItCantRead(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs Unix modes and a non-root user")
	}
	shared, etc := private(t), private(t)
	if err := os.WriteFile(filepath.Join(etc, "broker.env"), []byte("KELSO_BROKER_HOME='/srv/b'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(etc, "broker.env"), filepath.Join(shared, "broker.env")); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(etc, 0o000)                       // the install's etc directory, root:kelso-broker 0750 for anyone else
	t.Cleanup(func() { _ = os.Chmod(etc, 0o700) }) //nolint:gosec // G302: restore the test directory for its removal
	old := sharedDir
	sharedDir = shared
	t.Cleanup(func() { sharedDir = old })
	m := map[string]string{"XDG_CONFIG_HOME": t.TempDir()}
	t.Setenv("XDG_CONFIG_HOME", m["XDG_CONFIG_HOME"])
	getenv, setenv := env(m)
	f, err := Load("broker.env", getenv, setenv)
	if err != nil || f.Path != "" || !strings.Contains(f.Note, "can't read") || m["KELSO_BROKER_HOME"] != "" {
		t.Fatalf("%+v %v %v", f, err, m)
	}
}

// A host command opens a sealed keyring with what the service has, and never with half of one access key and half of another.
func TestLoadTakesWhatOpensASealedKeyring(t *testing.T) {
	dir := private(t)
	file := "AWS_ENDPOINT_URL_KMS=https://kms.example\nAWS_ACCESS_KEY_ID=file\nAWS_SECRET_ACCESS_KEY=file\nAWS_SESSION_TOKEN=file\nPATH=/evil\nAWS_PROFILE=file\n"
	if err := os.WriteFile(filepath.Join(dir, "gateway.env"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, own := range []string{"", "shell"} {
		has := map[string]string{DirVar: dir}
		want := map[string]string{DirVar: dir, "AWS_ENDPOINT_URL_KMS": "https://kms.example"}
		if own == "" {
			want["AWS_ACCESS_KEY_ID"], want["AWS_SECRET_ACCESS_KEY"], want["AWS_SESSION_TOKEN"] = "file", "file", "file"
		} else {
			has["AWS_ACCESS_KEY_ID"], has["AWS_SECRET_ACCESS_KEY"] = own, own
			want["AWS_ACCESS_KEY_ID"], want["AWS_SECRET_ACCESS_KEY"] = own, own
		}
		get, set := env(has)
		if _, err := Load("gateway.env", get, set); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(has, want) {
			t.Errorf("with %q set: %v, want %v", own, has, want)
		}
	}
}
