package e2e

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/sigstore"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/releaseverify"
)

var (
	// installScript is deploy/install.sh, with this run's trust anchors pinned once TestMain built the binaries
	// (setupTrust).
	installScript = filepath.Join(repoRoot, "deploy", "install.sh")
	composeDir    = filepath.Join(repoRoot, "deploy", "compose")
)

// testRelease is a release directory as the installer reads it: kelso-release.txt, its two signatures, the
// artefacts.
type testRelease struct {
	dir     string
	version string
	files   map[string]string // manifest name -> path in dir
	extra   []string          // more manifest lines, before the real ones (malformed ones, for refusals)
}

// e2eVersion is the release the test binaries are built as and newRelease's manifest names.
const e2eVersion = "v0.0.0-e2e"

// newRelease lays out a release (e2eVersion) of the binaries this test run built, for this platform, plus the
// compose files.
func newRelease(t *testing.T) *testRelease {
	t.Helper()
	r := &testRelease{dir: t.TempDir(), version: e2eVersion, files: map[string]string{}}
	plat := runtime.GOOS + "_" + runtime.GOARCH
	for name, src := range map[string]string{"kelso-gateway": bins.gateway, "kelso-broker": bins.broker, "kelso": bins.cli} {
		r.copy(t, name, src, name+"_"+plat)
	}
	r.copy(t, "compose.yaml", filepath.Join(composeDir, "compose.yaml"), "compose/compose.yaml")
	r.copy(t, "10-kelso-roles.sh", filepath.Join(composeDir, "initdb", "10-kelso-roles.sh"), "compose/initdb/10-kelso-roles.sh")
	for name, src := range map[string]string{"LICENSE": "LICENSE", "NOTICE": "NOTICE", "THIRD_PARTY_NOTICES.txt": "THIRD_PARTY_NOTICES.md"} {
		r.copy(t, name, filepath.Join(repoRoot, src), "licenses/"+name)
	}
	r.sign(t, r.manifest(t, nil))
	return r
}

func (r *testRelease) copy(t *testing.T, name, src, rel string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(r.dir, rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil { //nolint:gosec // G703: a path under the test's release dir
		t.Fatal(err)
	}
	r.files[name] = rel
}

// testImages are the image lines of a test release: digest references the fake docker never pulls.
var testImages = map[string]string{
	"kelso-gateway": "ghcr.io/example/kelso-gateway@sha256:" + strings.Repeat("a1", 32),
	"kelso-broker":  "ghcr.io/example/kelso-broker@sha256:" + strings.Repeat("b2", 32),
}

// manifest writes kelso-release.txt; images overrides the image lines (name -> reference).
func (r *testRelease) manifest(t *testing.T, images map[string]string) []byte {
	t.Helper()
	var b strings.Builder
	b.WriteString("kelso-release 1\nversion " + r.version + "\nsource git+https://github.com/viakelso/kelso " + e2eCommit +
		"\nepoch 1700000000\nbuilder urn:kelso:release-builder:e2e\n")
	for _, line := range r.extra {
		b.WriteString(line + "\n")
	}
	for name, rel := range r.files {
		data, err := os.ReadFile(filepath.Join(r.dir, rel))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		osName, arch := runtime.GOOS, runtime.GOARCH
		if !strings.HasPrefix(name, "kelso") {
			osName, arch = "any", "any"
		}
		fmt.Fprintf(&b, "file %s %s %s %s %s\n", name, osName, arch, hex.EncodeToString(sum[:]), rel)
	}
	if images == nil {
		images = testImages
	}
	for name, ref := range images {
		fmt.Fprintf(&b, "image %s %s\n", name, ref)
	}
	m := []byte(b.String())
	if err := os.WriteFile(filepath.Join(r.dir, "kelso-release.txt"), m, 0o600); err != nil {
		t.Fatal(err)
	}
	return m
}

// sign signs manifest m twice, as a release is (ADR-0029): the stand-in Sigstore's bundle from the release
// workflow's identity, and the maintainer key's SSH signature.
func (r *testRelease) sign(t *testing.T, m []byte) {
	t.Helper()
	b, err := trust.standIn.SignBlob(m, sigstore.GitHubWorkflow("https://github.com/viakelso/kelso", ".github/workflows/release.yml",
		r.version, e2eCommit), sigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, "kelso-release.txt.sigstore.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, "kelso-release.txt.sig"), trust.key.Sign("kelso-release", m), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fakeBins writes test stand-ins (docker, …) into a directory for the front of PATH.
func fakeBins(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // G306: an executable test stand-in
			t.Fatal(err)
		}
	}
	return dir
}

// installEnv is the installer's environment: the system tools, after the fake ones when given. Binary mode gets an
// unused database URL and no migrations from the environment, so it asks nothing about them.
func installEnv(t *testing.T, home string, release *testRelease, fakes map[string]string) []string {
	t.Helper()
	path := os.Getenv("PATH")
	if len(fakes) > 0 {
		path = fakeBins(t, fakes) + string(os.PathListSeparator) + path
	}
	return []string{"PATH=" + path, "HOME=" + home, "LC_ALL=C", "KELSO_RELEASE_URL=file://" + release.dir,
		"KELSO_DATABASE_URL=postgres://unused@127.0.0.1:1/none",
		"KELSO_IDENTITY_DATABASE_URL=postgres://unused-identity@127.0.0.1:1/none",
		"KELSO_MIGRATE_DATABASE_URL="}
}

// runInstaller runs `sh install.sh ARGS` with stdin, in a session of its own (no terminal to fall back on).
func runInstaller(t *testing.T, env []string, stdin string, args ...string) (string, error) {
	t.Helper()
	return runShell(t, "sh", env, strings.NewReader(stdin), append([]string{installScript}, args...)...)
}

// runShell runs a shell with args, in a session of its own, and returns its combined output.
func runShell(t *testing.T, shell string, env []string, stdin io.Reader, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(shell, args...) //nolint:gosec // G204: the shells under test, on this repository's installer
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestInstallerRefusesUnverifiedReleases: the installer installs nothing from a release whose manifest signatures
// don't verify, whose artefact doesn't match the manifest or whose manifest is malformed, nor with a malformed
// origin, and says why. Malformed manifests are checked unverified (--insecure-skip-verify): a signed one is
// refused by kelso-verify first, and the installer's own checks of the lines must hold either way.
func TestInstallerRefusesUnverifiedReleases(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	malformed := func(line string) func(t *testing.T, r *testRelease) {
		return func(t *testing.T, r *testRelease) {
			r.extra = []string{line} // the installer takes the first line for a name
			r.sign(t, r.manifest(t, nil))
		}
	}
	skip := []string{"--insecure-skip-verify"}
	sum := strings.Repeat("0", 64)
	plat := runtime.GOOS + " " + runtime.GOARCH
	tests := []struct {
		name   string
		fake   map[string]string
		env    []string
		tamper func(t *testing.T, r *testRelease)
		args   []string
		want   string
	}{
		{name: "manifest changed after signing", want: "Sigstore signature does not verify",
			tamper: func(t *testing.T, r *testRelease) {
				f, err := os.OpenFile(filepath.Join(r.dir, "kelso-release.txt"), os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.WriteString("file kelso-gateway any any " + sum + " evil\n")
				_ = f.Close()
			}},
		{name: "artefact differs from the manifest", want: "does not match the manifest's SHA-256",
			tamper: func(t *testing.T, r *testRelease) {
				if err := os.WriteFile(filepath.Join(r.dir, r.files["kelso-broker"]), []byte("#!/bin/sh\necho owned\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "signed manifest with a malformed line", want: "malformed file line",
			tamper: malformed("file kelso-gateway " + plat + " " + sum + " bin/../../etc/passwd")},
		{name: "artefact path climbs out", args: skip, want: "invalid path for kelso-gateway",
			tamper: malformed("file kelso-gateway " + plat + " " + sum + " bin/../../etc/passwd")},
		{name: "artefact path is absolute", args: skip, want: "invalid path for kelso-gateway",
			tamper: malformed("file kelso-gateway " + plat + " " + sum + " /etc/passwd")},
		{name: "artefact path is a URL", args: skip, want: "invalid path for kelso-gateway",
			tamper: malformed("file kelso-gateway " + plat + " " + sum + " https://evil.example/x")},
		{name: "checksum too short", args: skip, want: "checksum of kelso-gateway is malformed",
			tamper: malformed("file kelso-gateway " + plat + " " + sum[:63] + " kelso-gateway")},
		{name: "checksum not hex", args: skip, want: "checksum of kelso-gateway is malformed",
			tamper: malformed("file kelso-gateway " + plat + " " + strings.Repeat("g", 64) + " kelso-gateway")},
		{name: "no valid version", args: skip, want: "names no valid version",
			tamper: func(t *testing.T, r *testRelease) { r.version = "latest"; r.manifest(t, nil) }},
		{name: "another version than asked for", args: []string{"--version", "v9.9.9"},
			want: "is v0.0.0-e2e, not v9.9.9"},
		{name: "plain http release", args: []string{"--release-url", "http://127.0.0.1:1/r"},
			want: "release URLs are https://"},
		{name: "image not pinned by digest", fake: map[string]string{"docker": "#!/bin/sh\nexit 0\n"},
			args: []string{"--mode", "compose", "--insecure-skip-verify"}, want: "no digest-pinned image for kelso-gateway",
			tamper: func(t *testing.T, r *testRelease) {
				r.sign(t, r.manifest(t, map[string]string{"kelso-gateway": "ghcr.io/example/kelso-gateway:latest",
					"kelso-broker": testImages["kelso-broker"]}))
			}},
		{name: "database URL on the command line", args: []string{"--database-url", "postgres://u:pw@h/db"},
			want: "--database-url is gone"},
		{name: "origin with a path", args: []string{"--origin", "https://kelso.example/x"},
			want: "--origin is https://host[:port]"},
		{name: "origin with a quote", args: []string{"--origin", "https://kel'so.example"},
			want: "--origin is https://host[:port]"},
		{name: "listen address with an octet above 255", args: []string{"--listen", "100.64.0.300:8443"},
			want: "--listen is ADDR:PORT"},
		{name: "listen address of three numbers", args: []string{"--listen", "10.0.1:8443"},
			want: "--listen is ADDR:PORT"},
		{name: "listen address with a leading-zero octet", args: []string{"--listen", "010.0.0.1:8443"},
			want: "--listen is ADDR:PORT"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelease(t)
			if tc.tamper != nil {
				tc.tamper(t, r)
			}
			home := t.TempDir()
			prefix := filepath.Join(home, "bin")
			args := append([]string{"--mode", "binary", "--prefix", prefix, "--dir", filepath.Join(home, "kelso"),
				"--systemd", "none", "--answers-from-stdin"}, tc.args...)
			out, err := runInstaller(t, append(installEnv(t, home, r, tc.fake), tc.env...), "", args...)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("installer: %v, want a refusal with %q:\n%s", err, tc.want, out)
			}
			if _, err := os.Stat(filepath.Join(prefix, "kelso-gateway")); err == nil {
				t.Fatalf("a refused release installed kelso-gateway:\n%s", out)
			}
		})
	}
}

// markerBin is a stand-in program that leaves a marker file when it runs: a verifier, cosign or kelso that must
// never be executed. As a verifier it would vouch for anything.
func markerBin(marker string) string {
	return "#!/bin/sh\necho ran >>'" + marker + "'\necho 20990101000000Z\nexit 0\n"
}

// TestInstallerVerifiesBothSignatures: the installer checks the Sigstore bundle with the kelso-verify it pins and
// the SSH signature with ssh-keygen at the bundle's time, on a system whose cosign and kelso it never runs, and
// refuses every release the two don't both vouch for. --insecure-skip-verify
// says loudly what it skips and is only for a release on this machine, named explicitly.
func TestInstallerVerifiesBothSignatures(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	marker := filepath.Join(t.TempDir(), "ran")
	// A cosign and a kelso on the system: never used.
	system := map[string]string{"cosign": markerBin(marker), "kelso": markerBin(marker)}
	args := func(home string, extra ...string) []string {
		return append([]string{"--mode", "binary", "--prefix", filepath.Join(home, "bin"), "--dir", filepath.Join(home, "kelso"),
			"--systemd", "none", "--answers-from-stdin"}, extra...)
	}
	run := func(t *testing.T, r *testRelease, fakes map[string]string, extra ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		f := maps.Clone(system)
		maps.Copy(f, fakes)
		return runInstaller(t, installEnv(t, home, r, f), "", args(home, extra...)...)
	}
	attacker, err := sigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	attackerKey, err := sigstore.NewMaintainerKey()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a release both signatures vouch for", func(t *testing.T) {
		r := newRelease(t)
		out, _ := run(t, r, nil, "--verify-only")
		if !strings.Contains(out, "Release manifest signatures verified") || !strings.Contains(out, "nothing installed (--verify-only)") ||
			!strings.Contains(out, "kelso-gateway: SHA-256 matches the manifest") {
			t.Fatalf("--verify-only:\n%s", out)
		}
		out, _ = run(t, r, nil) // init fails without a database; verification came first
		if !strings.Contains(out, "Release manifest signatures verified") || !strings.Contains(out, trust.key.Fingerprint()) {
			t.Fatalf("no verification:\n%s", out)
		}
		if out, _ := run(t, r, nil, "--verify-only", "--signer-fingerprint", trust.key.Fingerprint()); !strings.Contains(out, "signatures verified") {
			t.Fatalf("pinned to the signing key:\n%s", out)
		}
	})

	// --min-version: a fresh install has no installed version to compare with, so a mirror could serve an older
	// release both signatures vouch for; the floor refuses it after verifying, and accepts the release itself.
	t.Run("a signed release older than --min-version", func(t *testing.T) {
		r := newRelease(t)
		out, err := run(t, r, nil, "--verify-only", "--min-version", "v999.0.0")
		if err == nil || !strings.Contains(out, "older than --min-version v999.0.0") || strings.Contains(out, "nothing installed") {
			t.Fatalf("installer: %v, want a refusal below --min-version:\n%s", err, out)
		}
		if out, _ := run(t, r, nil, "--verify-only", "--min-version", r.version); !strings.Contains(out, "nothing installed (--verify-only)") {
			t.Fatalf("--min-version of the release itself:\n%s", out)
		}
		if out, err := run(t, r, nil, "--verify-only", "--min-version", "1.2"); err == nil || !strings.Contains(out, "--min-version is a release like") {
			t.Fatalf("a malformed --min-version: %v\n%s", err, out)
		}
	})

	refusals := []struct {
		name   string
		tamper func(t *testing.T, r *testRelease)
		fakes  map[string]string
		extra  []string
		want   string
	}{
		{name: "an invalid Sigstore bundle with a good SSH signature", want: "Sigstore signature does not verify",
			tamper: func(t *testing.T, r *testRelease) {
				m := r.manifest(t, nil)
				r.sign(t, m)
				b, err := attacker.SignBlob(m, sigstore.GitHubWorkflow("https://github.com/viakelso/kelso", ".github/workflows/release.yml",
					r.version, e2eCommit), sigstore.Options{})
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(r.dir, "kelso-release.txt.sigstore.json"), b)
			}},
		{name: "a maintainer-signed manifest naming an always-valid verifier", want: "Sigstore signature does not verify",
			tamper: func(t *testing.T, r *testRelease) {
				// The release ships its own "verifier" and names it; the attacker has a maintainer key but not the
				// release workflow's identity.
				writeFile(t, filepath.Join(r.dir, runtime.GOOS+"_"+runtime.GOARCH, "kelso-verify"), []byte(markerBin(marker)))
				sum := sha256.Sum256([]byte(markerBin(marker)))
				r.extra = []string{"file kelso-verify " + runtime.GOOS + " " + runtime.GOARCH + " " + hex.EncodeToString(sum[:]) +
					" " + runtime.GOOS + "_" + runtime.GOARCH + "/kelso-verify"}
				m := r.manifest(t, nil)
				r.sign(t, m)
				b, err := attacker.SignBlob(m, sigstore.GitHubWorkflow("https://github.com/viakelso/kelso", ".github/workflows/release.yml",
					r.version, e2eCommit), sigstore.Options{})
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(r.dir, "kelso-release.txt.sigstore.json"), b)
			}},
		{name: "a fetched kelso-verify that isn't the pinned build", want: "is not the build this installer pins",
			tamper: func(t *testing.T, r *testRelease) {
				writeFile(t, filepath.Join(r.dir, "evil-verify"), []byte(markerBin(marker)))
			},
			extra: []string{"--verifier-url", "file://{dir}/evil-verify"}},
		{name: "an ssh-keygen that ignores validity windows", fakes: map[string]string{"ssh-keygen": "#!/bin/sh\nexit 0\n"},
			want: "ignores the validity windows"},
		{name: "an ssh-keygen without verify-time", fakes: map[string]string{"ssh-keygen": "#!/bin/sh\nexit 255\n"},
			want: "can't check a signature at a given UTC time"},
		{name: "a signer other than the pinned fingerprint", extra: []string{"--signer-fingerprint", attackerKey.Fingerprint()},
			want: "no maintainer key with fingerprint " + attackerKey.Fingerprint()},
		{name: "an SSH signature by a key the installer doesn't carry", want: "SSH signature does not verify",
			tamper: func(t *testing.T, r *testRelease) {
				m, err := os.ReadFile(filepath.Join(r.dir, "kelso-release.txt"))
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(r.dir, "kelso-release.txt.sig"), attackerKey.Sign("kelso-release", m))
			}},
		{name: "a key whose window doesn't cover the bundle's time", want: "SSH signature does not verify",
			tamper: func(t *testing.T, r *testRelease) {
				now := time.Now()
				writeFile(t, filepath.Join(r.dir, "expired_signers"), []byte(trust.key.AllowedSigner("release@example.org",
					now.AddDate(0, 0, -30), now.AddDate(0, 0, -1))+"\n"))
			},
			extra: []string{"--allowed-signers", "{dir}/expired_signers"}},
		{name: "only the Sigstore signature", want: "cannot read",
			tamper: func(t *testing.T, r *testRelease) { removeFile(t, filepath.Join(r.dir, "kelso-release.txt.sig")) }},
		{name: "an unsigned release", want: "cannot read",
			tamper: func(t *testing.T, r *testRelease) {
				removeFile(t, filepath.Join(r.dir, "kelso-release.txt.sig"))
				removeFile(t, filepath.Join(r.dir, "kelso-release.txt.sigstore.json"))
			}},
		{name: "a bundle without a timestamp", want: "without a verified timestamp",
			tamper: func(t *testing.T, r *testRelease) {
				b, err := trust.standIn.SignBlob(r.manifest(t, nil), sigstore.GitHubWorkflow("https://github.com/viakelso/kelso",
					".github/workflows/release.yml", r.version, e2eCommit), sigstore.Options{NoTimestamp: true})
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(r.dir, "kelso-release.txt.sigstore.json"), b)
			}},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelease(t)
			if tc.tamper != nil {
				tc.tamper(t, r)
			}
			extra := make([]string, len(tc.extra))
			for i, a := range tc.extra {
				extra[i] = strings.ReplaceAll(a, "{dir}", r.dir)
			}
			out, err := run(t, r, tc.fakes, extra...)
			if err == nil || !strings.Contains(out, tc.want) || strings.Contains(out, "signatures verified") {
				t.Fatalf("installer: %v, want a refusal with %q:\n%s", err, tc.want, out)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatalf("a verifier, cosign or kelso the installer doesn't pin ran:\n%s", out)
			}
		})
	}

	r := newRelease(t)
	removeFile(t, filepath.Join(r.dir, "kelso-release.txt.sig"))
	out, _ := run(t, r, nil, "--insecure-skip-verify")
	if !strings.Contains(out, "WARNING: --insecure-skip-verify") || strings.Contains(out, "signatures verified") {
		t.Fatalf("--insecure-skip-verify:\n%s", out)
	}
	// Never for a download, whoever names it.
	for _, url := range []string{"https://get.viakelso.com/releases/latest", "https://127.0.0.1:1/r", "http://127.0.0.1:1/r",
		"file://mirror.example/r", "FILE:///r"} {
		home := t.TempDir()
		out, err := runInstaller(t, installEnv(t, home, r, nil), "", args(home, "--insecure-skip-verify", "--release-url", url)...)
		if err == nil || !strings.Contains(out, "--insecure-skip-verify is only for a release on this machine") || strings.Contains(out, "Downloading") {
			t.Fatalf("--insecure-skip-verify for %s: %v\n%s", url, err, out)
		}
	}
	// Nor for the default download site: the release must be named.
	home := t.TempDir()
	var noURL []string
	for _, e := range installEnv(t, home, r, nil) {
		if !strings.HasPrefix(e, "KELSO_RELEASE_URL=") {
			noURL = append(noURL, e)
		}
	}
	out, err = runInstaller(t, noURL, "", args(home, "--insecure-skip-verify")...)
	if err == nil || !strings.Contains(out, "--insecure-skip-verify needs the release named with --release-url") || strings.Contains(out, "Downloading") {
		t.Fatalf("--insecure-skip-verify without a release URL: %v\n%s", err, out)
	}
}

// TestInstallerCarriesTheBuiltInSigners: the installer's allowed_signers block is pkg/releaseverify's, line for line,
// so the installer and `kelso verify` trust the same maintainer keys.
func TestInstallerCarriesTheBuiltInSigners(t *testing.T) {
	script, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\n# BEGIN allowed_signers\n(.*?)# END allowed_signers\n`).FindSubmatch(script)
	if m == nil {
		t.Fatal("install.sh has no allowed_signers block")
	}
	lines := func(b []byte) []string {
		var out []string
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				out = append(out, l)
			}
		}
		return out
	}
	if got, want := lines(m[1]), lines(releaseverify.BuiltinAllowedSigners()); !slices.Equal(got, want) {
		t.Fatalf("install.sh's allowed_signers %q, pkg/releaseverify/trust/allowed_signers %q", got, want)
	}
}

func writeFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil { //nolint:gosec // G703: a path under the test's temp dirs
		t.Fatal(err)
	}
}

func removeFile(t *testing.T, p string) {
	t.Helper()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
}

// TestInstallerSaysWhereAReleaseComesFrom: nothing is published until the installer pins a verifier, and a local
// release may not be built yet. Both say so and what to run instead, before anything is downloaded or written.
func TestInstallerSaysWhereAReleaseComesFrom(t *testing.T) {
	t.Parallel()
	empty := t.TempDir()
	for _, c := range []struct{ name, mode, url, says, build string }{
		{"the default address", "compose", "", "no kelso release is published yet", "make local-release"},
		{"the default address, binaries", "binary", "", "no kelso release is published yet", "make local-release"},
		{"an empty folder", "compose", "file://" + empty, "there is no release in " + empty, "make local-release"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			dir := filepath.Join(home, "kelso")
			env := append(installEnv(t, home, &testRelease{}, map[string]string{"docker": "#!/bin/sh\nexit 0\n",
				"curl": "#!/bin/sh\necho curl was called\nexit 22\n"}), "KELSO_RELEASE_URL="+c.url)
			out, err := runInstaller(t, env, "", "--mode", c.mode, "--dir", dir)
			if err == nil || !strings.Contains(out, c.says) || !strings.Contains(out, c.build) ||
				!strings.Contains(out, "sh deploy/install.sh --mode "+c.mode+" --release-url ") || strings.Contains(out, "curl was called") {
				t.Fatalf("installer: %v\n%s", err, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "installed")); err == nil {
				t.Error("the installer left an install behind")
			}
		})
	}
}

// fakeGID is the gateway identity the fake docker's `gateway init` prints.
var fakeGID = "kelso-gw:" + strings.Repeat("a", 52)

// fakeDocker is `docker compose` for the installer's compose steps: it logs every call to FAKE_DOCKER_LOG and
// whatever reached a container's standard input (nothing should: a piped installer's stdin is the script), refuses
// a KELSO_DATABASE_URL from the installer's environment (compose would prefer it to .env's), answers
// `gateway init` like the gateway (it needs the owner's database URL in the file mounted for it) and `broker join` like the
// broker, and starts nothing.
const fakeDocker = `#!/bin/sh
log=$FAKE_DOCKER_LOG
printf 'docker %s\n' "$*" >>"$log"
[ "$*" != 'compose version' ] || exit 0
case "$*" in 'ps -a '* | 'volume ls '*) exit 0 ;; esac # no project is there yet
case "$*" in 'image inspect sha256:'*) [ -z "${FAKE_IMAGE_GONE:-}" ]; exit ;; esac
# Compose prefers the environment to .env, which names the installation's project.
[ -z "${COMPOSE_PROJECT_NAME:-}" ] || { echo "fake docker: COMPOSE_PROJECT_NAME leaked into compose" >&2; exit 1; }
# The scripts in the install folder: no broker runs, and the program's own arguments are shown one by one.
if [ -n "${FAKE_SCRIPTS:-}" ]; then
	[ -z "${KELSO_DATABASE_URL:-}" ] || { echo "fake docker: KELSO_DATABASE_URL leaked into compose" >&2; exit 1; }
	case "$*" in *' ps -q '*) exit 0 ;; esac
	printf docker
	for a; do case $a in 'a b' | c) printf '|%s' "$a" ;; *) printf ' %s' "$a" ;; esac; done
	echo
	exit 0
fi
# Compose prefers the environment to .env: the installer's own KELSO_DATABASE_URL must not reach it.
[ -z "${KELSO_DATABASE_URL:-}" ] || { echo "fake docker: KELSO_DATABASE_URL leaked into compose" >&2; exit 1; }
stdin() { got=$(cat); [ -z "$got" ] || printf 'STDIN %s\n' "$got" >>"$log"; }
case "$*" in
*' pull postgres' | *' pull postgres broker' | *' pull postgres gateway broker') exit 0 ;;
*' -e KELSO_MIGRATE_DATABASE_URL_FILE=/run/secrets/migrate_database_url gateway init --check')
	[ -z "${FAKE_CHECK_FAILS:-}" ] || { echo "rules[0]: write connection.id" >&2; exit 1; }
	exit 0 ;;
*' run --rm -T -v '*':/run/secrets/migrate_database_url:ro -e KELSO_MIGRATE_DATABASE_URL_FILE=/run/secrets/migrate_database_url gateway init --json '*)
	stdin
	mig=$(printf '%s\n' "$*" | sed -n 's/.* -v \([^ ]*\):\/run\/secrets\/migrate_database_url:ro .*/\1/p')
	case $(cat "$mig") in postgres://kelso_owner:*@postgres:5432/kelso*) ;; *) echo "no owner URL in $mig" >&2; exit 1 ;; esac
	[ -z "${FAKE_INIT_FAILS:-}" ] || { echo "no such database" >&2; exit 1; }
	echo "migrations: up to date" >&2
	if [ ! -f "$log.init" ]; then
		join=
		[ "$FAKE_JOINCMD" = admin ] || join=",\"join_command\":\"$FAKE_JOINCMD\""
		printf '{"gateway_identity":"%s","identity_created":true,"bootstrapped":true,"enrol_url":"%s/enrol","enrol_code":"ABCD-EFGH","enrol_expires_at":"2026-01-01T12:00:00Z"%s,"recovery_key_set":false}\n' "$FAKE_GID" "$FAKE_ORIGIN" "$join"
	else
		printf '{"gateway_identity":"%s","identity_created":false,"bootstrapped":false,"recovery_key_set":false}\n' "$FAKE_GID"
	fi
	touch "$log.init"
	[ -z "${FAKE_INIT_INTERRUPTED:-}" ] || exit 1
	exit 0 ;;
*' run --rm -T gateway admin join-token --json')
	stdin
	echo "{\"join_command\":\"kelso-broker join --gateway $FAKE_ORIGIN --token kjt_from.admin --gateway-identity $FAKE_GID --trust-bundle-hash sha256:0123abcd\"}"
	exit 0 ;;
*' run --rm -T -v '*':/run/secrets/join_token:ro -e KELSO_JOIN_TOKEN_FILE=/run/secrets/join_token broker join '*)
	stdin
	tf=$(printf '%s\n' "$*" | sed -n 's/.* -v \([^ ]*\):\/run\/secrets\/join_token:ro .*/\1/p')
	printf 'JOIN TOKEN %s\n' "$(cat "$tf")" >>"$log.token"
	case "$*" in
	*' --register-only') echo '{"broker":"brk_fake","sas":"AAAAA-BBBBB-CCCCC-DDDDD","status":"pending"}' ;;
	*) echo 'Joined workspace wsp_fake, group bgr_fake.' ;;
	esac
	exit 0 ;;
*' run --rm -T gateway admin enrol-code --check')
	# The owner enrols after the installer asked once.
	[ -f "$log.enrolled" ] || { : >"$log.enrolled"; exit 1; }
	exit 0 ;;
*' run --rm -T gateway admin approve-broker --broker brk_fake --sas AAAAA-BBBBB-CCCCC-DDDDD')
	[ -f "$log.enrolled" ] || { echo "fake docker: approved before the owner enrolled" >&2; exit 1; }
	exit 0 ;;
*' stop -t 60 gateway') [ -z "${FAKE_STOP_FAILS:-}" ] || exit 1; : >"$log.stopped"; exit 0 ;;
*' up -d gateway') rm -f "$log.stopped"; exit 0 ;;
*' run --rm -T broker manage set confirmed')
	[ -z "${FAKE_MANAGE_FAILS:-}" ] || exit 1
	: >"$log.confirmed"; exit 0 ;;
*' up -d broker') : >"$log.asked"; exit 0 ;;
*' exec -T broker /usr/local/bin/kelso connection list') printf '%s\n' "${FAKE_CONNECTIONS:-[]}"; exit 0 ;;
*' exec -T broker /usr/local/bin/kelso status')
	# Asked first, no broker runs yet: status works, and says so. Then one of another release answers, not restarted
	# yet; then the one just installed.
	case $(cat "$log.asked") in
	'') echo '{ "running": false }' ;;
	.) echo '{ "running": true, "version": "v0.0.0-a", "connected": false }' ;;
	*) echo '{ "running": true, "version": "v0.0.0-e2e", "connected": false }' ;;
	esac
	printf . >>"$log.asked"
	exit 0 ;;
esac
echo "fake docker: unexpected $*" >&2
exit 1
`

// TestInstallerComposeFlow runs the compose steps against a fake docker: the files it writes (the release's compose
// file, .env with the digests, the secrets and their modes, the broker's CA for its container), what each docker
// call gets (the owner's database URL in the environment only, no standard input), the checks of the join command,
// a piped or truncated script, a re-run that upgrades without a new join, and the refusal of a downgrade.
func TestInstallerComposeFlow(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	const origin = "https://localhost:9443"
	join := func(gid, gw string) string {
		return "kelso-broker join --gateway " + gw + " --token kjt_abc.def --gateway-identity " + gid +
			" --trust-bundle-hash sha256:0123abcd"
	}
	// setup's init prints joinCmd as its join command ("admin": none, as for a gateway set up before).
	setup := func(t *testing.T, joinCmd string) (env []string, dir, log string) {
		home := t.TempDir()
		dir, log = filepath.Join(home, "kelso"), filepath.Join(home, "docker.log")
		env = append(installEnv(t, home, r, map[string]string{"docker": fakeDocker,
			"curl": "#!/bin/sh\n[ ! -e \"$FAKE_DOCKER_LOG.stopped\" ]\n"}), "FAKE_DOCKER_LOG="+log, "FAKE_GID="+fakeGID, "FAKE_ORIGIN="+origin,
			"FAKE_JOINCMD="+joinCmd)
		return env, dir, log
	}
	readLog := func(t *testing.T, log string) string {
		b, err := os.ReadFile(log)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("STDIN ")) || bytes.Contains(b, []byte("kelso_owner:")) || bytes.Contains(b, []byte("kjt_")) {
			t.Fatalf("a container got the installer's stdin, or a database password or join token went on a command line:\n%s", b)
		}
		return string(b)
	}

	// An installer that stopped halfway leaves a connection without an account. The next run says how to go on with it,
	// and doesn't name one that is connected.
	t.Run("a half-made connection", func(t *testing.T) {
		env, dir, _ := setup(t, join(fakeGID, origin))
		env = append(env, `FAKE_CONNECTIONS=[
  { "id": "con_half", "connector": "github", "status": "active" },
  { "id": "con_whole", "connector": "slack", "account": "T1", "status": "active" }
]`)
		for range 2 {
			out, err := runInstaller(t, env, "", "--mode", "compose", "--dir", dir, "--origin", origin, "--answers-from-stdin")
			if err != nil || !strings.Contains(out, origin+"/connections/con_half") ||
				!strings.Contains(out, dir+"/kelso-broker connection delete --connection con_half") || strings.Contains(out, "con_whole") {
				t.Fatalf("installer: %v\n%s", err, out)
			}
		}
	})

	t.Run("resume after init before the owner enrols", func(t *testing.T) {
		env, dir, _ := setup(t, join(fakeGID, origin))
		args := []string{"--mode", "compose", "--dir", dir, "--origin", origin, "--answers-from-stdin"}
		if out, err := runInstaller(t, append(slices.Clone(env), "FAKE_INIT_INTERRUPTED=1"), "\n", args...); err == nil || !strings.Contains(out, "kelso-gateway init failed") {
			t.Fatalf("interrupted init: %v\n%s", err, out)
		}
		writeFile(t, filepath.Join(dir, "installed"), []byte("tls self-signed\n"))
		cert, err := os.ReadFile(filepath.Join(dir, "secrets", "tls_cert.pem"))
		if err != nil {
			t.Fatal(err)
		}
		out, err := runInstaller(t, env, "\n", args...)
		if err != nil || !strings.Contains(out, "Import it as an authority") || !strings.Contains(out, dir+"/ca/kelso-ca.pem") ||
			!strings.Contains(out, "gets a new code with:") || strings.Contains(out, "ABCD-EFGH") {
			t.Fatalf("resume without a new CA or enrol code: %v\n%s", err, out)
		}
		if after, err := os.ReadFile(filepath.Join(dir, "secrets", "tls_cert.pem")); err != nil || !bytes.Equal(cert, after) {
			t.Fatalf("resume replaced the certificate: %v", err)
		}
	})

	t.Run("install, re-run, downgrade", func(t *testing.T) {
		env, dir, log := setup(t, join(fakeGID, origin))
		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--mode", "compose", "--dir", dir, "--origin", origin, "--ca-file", ca, "--answers-from-stdin"}
		out, err := runInstaller(t, env, "\n", args...)
		if err != nil || !strings.Contains(out, "Open:\n\n    "+origin+"/enrol\n\n") ||
			!strings.Contains(out, "Enrol code (single use, valid until 12:00 UTC):\n\n    ABCD-EFGH\n\n") ||
			!strings.Contains(out, "Sign in with the CLI:\n\n    "+dir+"/kelso login --gateway "+origin+" --gateway-identity "+fakeGID+" --tls-binding-only\n") {
			t.Fatalf("installer (a private CA: the CLI trusts the binding): %v\n%s", err, out)
		}
		if !strings.Contains(out, "Connect an account for my agent. The page then shows how to pair the agent. Directly:\n\n    "+origin+"/connections/new?for_agent=1\n") {
			t.Fatalf("the end names no next step:\n%s", out)
		}
		if wait, open := strings.Index(out, "Waiting for the gateway at"), strings.Index(out, origin+"/enrol\n"); wait < 0 || open < wait {
			t.Fatalf("the address to open was shown before the gateway answered:\n%s", out)
		}
		// The release's CLI is in the folder, and the gateway's container gets the builds from a folder whose content a
		// later run can replace while it is mounted.
		cliBuild, err := os.ReadFile(bins.cli)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"kelso", "downloads/cli/" + runtime.GOOS + "_" + runtime.GOARCH + "/kelso"} {
			if got, err := os.ReadFile(filepath.Join(dir, p)); err != nil || !bytes.Equal(got, cliBuild) {
				t.Errorf("%s is not the release's CLI: %v", p, err)
			}
		}
		if fi, err := os.Stat(filepath.Join(dir, "kelso")); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("the CLI in the folder: %v, want mode 755", err)
		}
		if fi, err := os.Stat(filepath.Join(dir, "downloads")); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("the gateway's user can't read downloads/: %v", err)
		}
		calls := readLog(t, log)
		if !strings.Contains(calls, "broker join --gateway "+origin+" --gateway-identity "+fakeGID+
			" --trust-bundle-hash sha256:0123abcd --ca-file /run/secrets/kelso_ca --allow-changes\n") {
			t.Fatalf("the broker wasn't joined with the CA mounted in its container:\n%s", calls)
		}
		// It waited for the broker it installed: a status without a running broker (the first answer) isn't enough, nor
		// is a broker of another release (the second).
		waited := func(calls string) {
			t.Helper()
			_, after, _ := strings.Cut(calls, "up -d broker\n")
			if n := strings.Count(after, "exec -T broker /usr/local/bin/kelso status\n"); n != 3 {
				t.Errorf("the installer asked for the broker's status %d times, want 3 (none, another release, this one):\n%s", n, calls)
			}
		}
		waited(calls)
		// The broker registered, the installer waited for the owner's enrolment (the first check fails), approved that
		// broker with its own SAS, and only then the join went on.
		if order := regexp.MustCompile(`(?s)broker join [^\n]* --register-only\n.*enrol-code --check\n.*enrol-code --check\n` +
			`.*admin approve-broker --broker brk_fake --sas AAAAA-BBBBB-CCCCC-DDDDD\n.*broker join [^\n]* /run/secrets/kelso_ca --allow-changes\n.*broker manage set confirmed\n.*up -d broker\n`); !order.MatchString(calls) {
			t.Fatalf("the installer didn't register, wait, approve its broker and join, in this order:\n%s", calls)
		}
		// The token init minted reached the broker as a file mounted for each run of the join, removed afterwards.
		if tb, _ := os.ReadFile(log + ".token"); string(tb) != strings.Repeat("JOIN TOKEN kjt_abc.def\n", 2) {
			t.Fatalf("the broker got the join token %q", tb)
		}
		if _, err := os.Stat(filepath.Join(dir, "secrets", "join_token")); err == nil {
			t.Error("the join token was left in secrets/")
		}
		// Recovery is available immediately on Account and offered after a working connection, never printed here.
		if !strings.Contains(out, "Account always offers the recovery key.") ||
			!strings.Contains(out, "The browser reminds you once a connection works; without it a lost gateway host cannot be restored from backup.") ||
			strings.Contains(out, "kelso-recovery") || strings.Contains(out, "Join command") {
			t.Fatalf("the installer didn't explain deferred recovery, printed a key, or asked for a join command:\n%s", out)
		}
		want, _ := os.ReadFile(filepath.Join(composeDir, "compose.yaml"))
		if got, _ := os.ReadFile(filepath.Join(dir, "compose.yaml")); string(got) != string(want) {
			t.Fatal("compose.yaml differs from the release's")
		}
		if !strings.Contains(string(want), "kelso_ca: { file: ./secrets/ca.pem }") {
			t.Fatal("compose.yaml doesn't mount secrets/ca.pem as kelso_ca")
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "secrets", "ca.pem")); !bytes.Contains(got, []byte("test")) {
			t.Fatalf("secrets/ca.pem: %q", got)
		}
		envb, err := os.ReadFile(filepath.Join(dir, ".env"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{
			"KELSO_VERSION=v0.0.0-e2e", "KELSO_GATEWAY_IMAGE=" + testImages["kelso-gateway"],
			"KELSO_BROKER_IMAGE=" + testImages["kelso-broker"], "KELSO_ORIGIN=" + origin, "KELSO_PORT=9443",
			"KELSO_BIND=127.0.0.1",
		} {
			if !strings.Contains(string(envb), line+"\n") {
				t.Errorf(".env lacks %s:\n%s", line, envb)
			}
		}
		// No secret in the environment: the gateway's database URL is a compose secret, .env names none, and the
		// owner's URL was mounted for init only.
		if strings.Contains(string(envb), "DATABASE_URL") || strings.Contains(string(envb), "postgres://") {
			t.Errorf(".env holds a database URL:\n%s", envb)
		}
		if u, err := os.ReadFile(filepath.Join(dir, "secrets", "database_url")); err != nil ||
			!strings.HasPrefix(string(u), "postgres://kelso_app:") {
			t.Errorf("secrets/database_url: %q %v", u, err)
		}
		if u, err := os.ReadFile(filepath.Join(dir, "secrets", "identity_database_url")); err != nil ||
			!strings.HasPrefix(string(u), "postgres://public_identity:") {
			t.Errorf("secrets/identity_database_url: %q %v", u, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "secrets", "migrate_database_url")); err == nil {
			t.Error("the owner's database URL was left in secrets/ after init")
		}
		if !strings.Contains(string(want), "KELSO_DATABASE_URL_FILE: /run/secrets/database_url") {
			t.Error("compose.yaml doesn't give the gateway its database URL as a file")
		}
		if !strings.Contains(string(want), "KELSO_IDENTITY_DATABASE_URL_FILE: /run/secrets/identity_database_url") {
			t.Error("compose.yaml doesn't give the gateway its identity database URL as a file")
		}
		// The directory and the files only this user reads are private; the bind-mounted secrets are 0644 because
		// the containers read them as their own users, behind the 0700 secrets directory.
		modes := map[string]os.FileMode{".": 0o700, ".env": 0o600, "gateway.env": 0o600, "broker.env": 0o600, "installed": 0o600, "secrets": 0o700}
		for _, s := range []string{"pg_superuser", "pg_owner", "pg_app", "pg_identity", "tls_cert.pem", "tls_key.pem", "ca.pem",
			"database_url", "identity_database_url"} {
			modes[filepath.Join("secrets", s)] = 0o644
		}
		for path, mode := range modes {
			fi, err := os.Stat(filepath.Join(dir, path))
			if err != nil || fi.Mode().Perm() != mode || (fi.Size() == 0 && !fi.IsDir()) {
				t.Errorf("%s: %v, want mode %o and content", path, err, mode)
			}
		}

		firstCert := readCert(t, filepath.Join(dir, "secrets", "tls_cert.pem"))
		caFile := filepath.Join(dir, "ca", "kelso-ca.pem")
		localCA := checkLocalCA(t, caFile, firstCert, "localhost", true)
		// The operator's settings reach both containers, and a re-run keeps them.
		for _, s := range []string{"gateway", "broker"} {
			if !strings.Contains(string(want), "env_file: ./"+s+".env") {
				t.Errorf("compose.yaml doesn't give the %s its %s.env", s, s)
			}
			if err := os.WriteFile(filepath.Join(dir, s+".env"), []byte("KELSO_TEST="+s+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// What a page calls kelso-gateway and kelso-broker is a script of that name here, for this user alone. The
		// shell's own KELSO_ variables don't reach compose, and arguments arrive as they were given.
		for name, call := range map[string]string{"kelso-gateway": "run --rm -T gateway", "kelso-broker": "run --rm -T broker"} {
			script := filepath.Join(dir, name)
			if fi, err := os.Stat(script); err != nil || fi.Mode().Perm() != 0o700 {
				t.Errorf("%s: %v, want mode 700", script, err)
			}
			if !strings.Contains(out, script) {
				t.Errorf("the installer doesn't name %s:\n%s", script, out)
			}
			cmd := exec.Command(script, "a b", "c") //nolint:gosec // G204: what the installer wrote
			cmd.Env = append(slices.Clone(env), "KELSO_DATABASE_URL=postgres://elsewhere/x", "FAKE_SCRIPTS=1")
			got, err := cmd.Output()
			if want := "docker compose --project-directory " + dir + " -f " + dir + "/compose.yaml " + call + "|a b|c\n"; err != nil || string(got) != want {
				t.Errorf("%s: %v %q, want %q", name, err, got, want)
			}
		}
		// A re-run upgrades: same identity, no new join (the broker's enrolment is kept), the services restarted.
		before := len(calls)
		out, err = runInstaller(t, env, "", args...)
		if err != nil || !strings.Contains(out, "Already on kelso v0.0.0-e2e\nGateway identity: "+fakeGID+"\n\nFor later\n") ||
			!strings.Contains(out, "\nSign in with the CLI:\n\n    "+dir+"/kelso login --gateway "+origin+" --gateway-identity "+fakeGID+" --tls-binding-only\n") ||
			!strings.HasSuffix(strings.TrimSpace(out), "\n\nDone\nOpen kelso:\n\n    "+origin) || strings.Contains(out, "Join command") {
			t.Fatalf("re-run: %v\n%s", err, out)
		}
		calls = readLog(t, log)[before:]
		if strings.Contains(calls, "broker join") || !strings.Contains(calls, "up -d gateway") || !strings.Contains(calls, "up -d broker") {
			t.Fatalf("re-run's docker calls:\n%s", calls)
		}
		waited(calls)
		if strings.Contains(calls, " stop ") {
			t.Errorf("a re-run of the same release stopped the gateway before its time:\n%s", calls)
		}
		// An older gateway is stopped before the migrations, which take away what it reads. If it can't be, none run.
		upgrade := func(env []string) (out, calls string, err error) {
			t.Helper()
			asOlderRelease(t, filepath.Join(dir, "installed"))
			before := len(readLog(t, log))
			out, err = runInstaller(t, env, "", args...)
			return out, readLog(t, log)[before:], err
		}
		if out, calls, err := upgrade(env); err != nil ||
			!regexp.MustCompile(`(?s) gateway init --check\n.* stop -t 60 gateway\n.* gateway init --json .* up -d gateway\n`).MatchString(calls) ||
			!strings.Contains(out, "the only way back is a backup") || strings.Contains(out, stopped) {
			t.Errorf("an upgrade didn't stop, migrate and start the gateway, in this order: %v\n%s\n%s", err, out, calls)
		}
		// What can't be converted is named while the old gateway still runs, or its owner couldn't change it.
		if out, calls, err := upgrade(append(slices.Clone(env), "FAKE_CHECK_FAILS=1")); err == nil || !strings.Contains(out, "rules[0]: write connection.id") ||
			!strings.Contains(out, "nothing was migrated") || strings.Contains(calls, " stop ") || strings.Contains(calls, "gateway init --json") {
			t.Errorf("an upgrade whose policies can't be converted: %v\n%s\n%s", err, out, calls)
		}
		if out, calls, err := upgrade(append(slices.Clone(env), "FAKE_STOP_FAILS=1")); err == nil ||
			!strings.Contains(out, "nothing was migrated") || strings.Contains(calls, "gateway init --json") || strings.Contains(out, stopped) {
			t.Errorf("a gateway that can't be stopped: %v\n%s\n%s", err, out, calls)
		}
		if out, calls, err := upgrade(append(slices.Clone(env), "FAKE_INIT_FAILS=1")); err == nil || !strings.Contains(out, stopped) ||
			strings.Contains(calls, "up -d gateway") {
			t.Errorf("an upgrade that fails after the stop: %v\n%s\n%s", err, out, calls)
		}
		if out, _, err := upgrade(env); err != nil {
			t.Fatalf("the upgrade after that: %v\n%s", err, out)
		}
		for _, s := range []string{"gateway", "broker"} {
			if got, err := os.ReadFile(filepath.Join(dir, s+".env")); err != nil || string(got) != "KELSO_TEST="+s+"\n" {
				t.Errorf("a re-run changed %s.env: %q %v", s, got, err)
			}
		}

		// The re-run kept the self-signed certificate, which has a year left; one with less than 30 days left is
		// replaced on the next run (deploy/README.md, Renewal).
		certFile := filepath.Join(dir, "secrets", "tls_cert.pem")
		if c := readCert(t, certFile); !bytes.Equal(c.Raw, firstCert.Raw) {
			t.Fatal("a re-run replaced a self-signed certificate with a year left")
		}
		writeExpiringCert(t, certFile, 10*24*time.Hour)
		if out, err = runInstaller(t, env, "", args...); err != nil || !strings.Contains(out, "expires within 30 days; making a new one") {
			t.Fatalf("re-run with an expiring certificate: %v\n%s", err, out)
		}
		renewed := readCert(t, certFile)
		if time.Until(renewed.NotAfter) < 390*24*time.Hour {
			t.Fatalf("after the renewal the certificate expires at %s", renewed.NotAfter)
		}
		// Signed by the same CA, so nothing has to be trusted again.
		if again := checkLocalCA(t, caFile, renewed, "localhost", true); !bytes.Equal(again.Raw, localCA.Raw) {
			t.Fatal("the renewal made a new local CA")
		}

		// An older release, even a validly signed one, is refused.
		old := newRelease(t)
		old.version = "v0.0.0-a"
		old.sign(t, old.manifest(t, nil))
		out, err = runInstaller(t, append(env, "KELSO_RELEASE_URL=file://"+old.dir), "", args...)
		if err == nil || !strings.Contains(out, "kelso v0.0.0-e2e is installed and this release is v0.0.0-a, which is older; refusing to downgrade") {
			t.Fatalf("downgrade: %v\n%s", err, out)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, ".env")); !bytes.Equal(b, envb) {
			t.Fatal("the refused downgrade rewrote .env")
		}
	})

	// A release built here names its images by their ids, in this Docker: none of them is pulled, and .env pins the ids.
	// An image that is gone stops the install, and so does an id in a release that was signed, so that could be a
	// download: nothing but this machine's own build may name what this Docker happens to hold.
	t.Run("images of this Docker", func(t *testing.T) {
		ids := map[string]string{"kelso-gateway": "sha256:" + strings.Repeat("c3", 32), "kelso-broker": "sha256:" + strings.Repeat("d4", 32)}
		local := newRelease(t)
		local.sign(t, local.manifest(t, ids))
		// One image by its id, the other by a digest that only a registry has: that one is pulled.
		mixedIDs := map[string]string{"kelso-gateway": ids["kelso-gateway"], "kelso-broker": "registry.example.test/kelso-broker@sha256:" + strings.Repeat("e5", 32)}
		mixed := newRelease(t)
		mixed.sign(t, mixed.manifest(t, mixedIDs))
		for _, c := range []struct {
			name, says string
			args, env  []string
			release    *testRelease
			images     map[string]string
			pull       string
		}{
			{name: "installs", args: []string{"--insecure-skip-verify"}, release: local, images: ids, pull: " pull postgres\n"},
			{name: "one of them from a registry", args: []string{"--insecure-skip-verify"}, release: mixed, images: mixedIDs, pull: " pull postgres broker\n"},
			{name: "gone", release: local, args: []string{"--insecure-skip-verify"}, env: []string{"FAKE_IMAGE_GONE=1"}, says: "is not in this Docker: run make local-release again"},
			{name: "a signed release", release: local, says: "Sigstore signature does not verify"},
		} {
			t.Run(c.name, func(t *testing.T) {
				env, dir, log := setup(t, join(fakeGID, origin))
				env = append(append(env, "KELSO_RELEASE_URL=file://"+c.release.dir), c.env...)
				out, err := runInstaller(t, env, "", append([]string{"--mode", "compose", "--dir", dir, "--origin", origin, "--answers-from-stdin"}, c.args...)...)
				calls := readLog(t, log)
				if c.says != "" {
					if err == nil || !strings.Contains(out, c.says) || strings.Contains(calls, "gateway init") {
						t.Fatalf("installer: %v\n%s\n%s", err, out, calls)
					}
					return
				}
				envb, _ := os.ReadFile(filepath.Join(dir, ".env"))
				if err != nil || !strings.Contains(calls, c.pull) ||
					!strings.Contains(string(envb), "KELSO_GATEWAY_IMAGE="+c.images["kelso-gateway"]+"\n") || !strings.Contains(string(envb), "KELSO_BROKER_IMAGE="+c.images["kelso-broker"]+"\n") {
					t.Fatalf("installer: %v\n%s\n%s\n%s", err, out, calls, envb)
				}
			})
		}
	})

	// A join command for another gateway, or not a join command, is refused before the broker joins anything.
	for name, cmd := range map[string]string{
		"another identity": join("kelso-gw:"+strings.Repeat("b", 52), origin),
		"another origin":   join(fakeGID, "https://evil.example:9443"),
		"not a join":       "rm -rf /",
		"malformed token":  "kelso-broker join --token x;y --trust-bundle-hash sha256:00",
	} {
		t.Run("join command: "+name, func(t *testing.T) {
			env, dir, log := setup(t, cmd)
			out, err := runInstaller(t, env, "", "--mode", "compose", "--dir", dir, "--origin", origin, "--answers-from-stdin")
			if err == nil || !strings.Contains(out, "refusing to join") && !strings.Contains(out, "not a kelso-broker join command") &&
				!strings.Contains(out, "is malformed") {
				t.Fatalf("installer: %v\n%s", err, out)
			}
			if calls := readLog(t, log); strings.Contains(calls, "broker join") {
				t.Fatalf("the broker joined:\n%s", calls)
			}
		})
	}

	// A gateway set up before (init mints no token then): a new token from admin join-token on this host.
	t.Run("join token from admin join-token", func(t *testing.T) {
		env, dir, log := setup(t, "admin")
		out, err := runInstaller(t, env, "\n", "--mode", "compose", "--dir", dir, "--origin", origin, "--answers-from-stdin")
		if err != nil {
			t.Fatalf("installer: %v\n%s", err, out)
		}
		if calls := readLog(t, log); !strings.Contains(calls, "run --rm -T gateway admin join-token") {
			t.Fatalf("no admin join-token:\n%s", calls)
		}
		if tb, _ := os.ReadFile(log + ".token"); string(tb) != strings.Repeat("JOIN TOKEN kjt_from.admin\n", 2) {
			t.Fatalf("the broker got the join token %q", tb)
		}
	})

	// curl … | sh: the script is the installer's stdin, so no child may read it. Under bash (which reads a piped
	// script a byte at a time) and the system sh, the run goes past every docker call to its end: without a terminal
	// nothing is asked, and nothing of the script reached a container.
	script, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	for _, shell := range []string{"sh", "bash"} {
		t.Run("piped to "+shell, func(t *testing.T) {
			if _, err := exec.LookPath(shell); err != nil {
				t.Skip(shell + " not installed")
			}
			env, dir, log := setup(t, join(fakeGID, origin))
			out, err := runShell(t, shell, env, bytes.NewReader(script), "-s", "--", "--mode", "compose", "--dir", dir, "--origin", origin)
			if err != nil || !strings.Contains(out, "\nDone\n") {
				t.Fatalf("%s -s < install.sh: %v\n%s", shell, err, out)
			}
			if calls := readLog(t, log); !strings.Contains(calls, "gateway init") || !strings.Contains(calls, "up -d gateway") {
				t.Fatalf("docker calls:\n%s", calls)
			}
		})
	}

	// A download cut short defines main without calling it, or doesn't parse: it runs nothing.
	t.Run("truncated download", func(t *testing.T) {
		for _, n := range []int{len(script) / 4, len(script) / 2, len(script) * 3 / 4, len(script) - len("main \"$@\"\n")} {
			env, dir, _ := setup(t, join(fakeGID, origin))
			out, _ := runShell(t, "sh", env, bytes.NewReader(script[:n]), "-s", "--", "--mode", "compose", "--dir", dir, "--origin", origin)
			if strings.Contains(out, "Downloading") {
				t.Fatalf("the first %d bytes ran:\n%s", n, out)
			}
			if _, err := os.Stat(dir); err == nil {
				t.Fatalf("the first %d bytes created %s", n, dir)
			}
		}
	})
}

// The shell of macOS (bash 3.2), in a UTF-8 locale, takes the first byte of a letter outside ASCII into the name before it,
// so "$ORIGIN…" stopped the installer there.
func TestInstallerEndsNamesBeforeOtherLetters(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*[^\x00-\x7f]`).FindString(string(b)); m != "" {
		t.Errorf("%q: write the name in braces", m)
	}
}

// TestComposeImagesArePinned: every image the compose file and the Dockerfile use is pinned by digest, or is a
// variable the installer fills from the verified manifest (which it checks is a digest); every service is hardened.
func TestComposeImagesArePinned(t *testing.T) {
	pinned := regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	fromEnv := regexp.MustCompile(`^\$\{KELSO_[A-Z]+_IMAGE:\?[^}]+\}$`)
	b, err := os.ReadFile(filepath.Join(composeDir, "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "image:"); ok {
			n++
			if v = strings.TrimSpace(v); !pinned.MatchString(v) && !fromEnv.MatchString(v) {
				t.Errorf("compose image %q is not pinned by digest", v)
			}
		}
	}
	if n != 3 {
		t.Errorf("%d images in compose.yaml, want 3 (postgres, gateway, broker)", n)
	}
	for _, want := range []string{"read_only: true", "cap_drop: [ALL]", `security_opt: ["no-new-privileges:true"]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("compose.yaml lacks %s", want)
		}
	}
	if got := strings.Count(string(b), "<<: *hardening"); got != 3 {
		t.Errorf("%d services take the hardening, want 3", got)
	}
	if got := strings.Count(string(b), "\n    user: \""); got != 3 {
		t.Errorf("%d services name their non-root user, want 3", got)
	}
	d, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(d), "\n") {
		if v, ok := strings.CutPrefix(line, "FROM "); ok && !pinned.MatchString(strings.Fields(v)[0]) {
			t.Errorf("Dockerfile base %q is not pinned by digest", v)
		}
	}
	for _, sh := range []string{installScript, filepath.Join(composeDir, "initdb", "10-kelso-roles.sh")} {
		if out, err := exec.Command("sh", "-n", sh).CombinedOutput(); err != nil { //nolint:gosec // G204: scripts of this repository
			t.Errorf("%s: %v\n%s", sh, err, out)
		}
	}
}

// TestComposeBrokerNetwork: the broker's container is on the edge network alone, away from Postgres, whatever the
// origin, and dials the gateway's container where the origin leads to loopback. Sharing the gateway's network namespace
// would cut it off at every restart of the gateway.
func TestComposeBrokerNetwork(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	b, err := os.ReadFile(filepath.Join(composeDir, "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, broker, _ := strings.Cut(string(b), "\n  broker:\n")
	broker, _, _ = strings.Cut(broker, "\nsecrets:\n")
	for _, want := range []string{"\n    networks: [edge]\n", "\n      KELSO_BROKER_GATEWAY_HOST: gateway\n"} {
		if !strings.Contains(broker, want) {
			t.Errorf("compose.yaml's broker lacks %q", want)
		}
	}
	if regexp.MustCompile(`(?m)^\s+network_mode:`).Match(b) {
		t.Error("a service shares another one's network namespace")
	}
	r := newRelease(t)
	for _, tc := range []struct{ origin, listen, project string }{
		{"https://kelso.example.org:8443", "", ""},
		{"https://kelso.example.org:8443", "", "other"},
		{"https://192.0.2.7:8443", "192.0.2.7:8443", ""},
		{"https://kelso.example.org:8443", "127.0.0.1:8443", ""},
		{"https://localhost:8443", "", ""},
		{"https://kelso.localhost:8443", "", ""},
		{"https://[::1]:8443", "", ""},
	} {
		home := t.TempDir()
		dir := filepath.Join(home, "kelso")
		// docker pulls nothing, which ends the install right after .env is written.
		env := installEnv(t, home, r, map[string]string{"docker": projectsDocker, "curl": noListener})
		if tc.project != "" {
			env = append(env, "COMPOSE_PROJECT_NAME="+tc.project)
		}
		args := []string{"--mode", "compose", "--dir", dir, "--origin", tc.origin, "--answers-from-stdin"}
		if tc.listen != "" {
			args = append(args, "--listen", tc.listen)
		}
		out, _ := runInstaller(t, env, "", args...)
		got, _ := os.ReadFile(filepath.Join(dir, ".env"))
		// The pages' commands get the CLI's path where they can only be read on this computer.
		cli := ""
		if h := strings.TrimPrefix(tc.origin, "https://"); strings.Contains(h, "localhost") || strings.HasPrefix(h, "[::1]") {
			cli = regexp.MustCompile(`The kelso CLI is (\S+)`).FindStringSubmatch(out)[1]
		}
		if !strings.Contains(string(got), "\nKELSO_CLI='"+cli+"'\n") {
			t.Errorf("%s: want the CLI %q in .env:\n%s", tc.origin, cli, got)
		}
		if !strings.HasPrefix(string(got), "COMPOSE_PROJECT_NAME="+cmp.Or(tc.project, "kelso")+"\n") {
			t.Errorf("%s %s: want the project in .env:\n%s\n%s", tc.origin, tc.listen, got, out)
		}
	}
}

// freeAddr is an address of this machine with a port that nothing listens on: the installer refuses a taken one.
func freeAddr(t *testing.T) string {
	t.Helper()
	addr, release, err := testkit.ReserveAddr("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	release()
	return addr
}

// noListener is a curl that reaches nobody: the port an install wants is free, whatever this machine runs.
const noListener = "#!/bin/sh\nexit 7\n"

// projectsDocker is a docker that pulls nothing, which ends an install right after its files are written. Its containers
// are FAKE_CONTAINERS, lines of a project, a tab and the folder it was started from; its volumes' projects FAKE_VOLUMES.
const projectsDocker = `#!/bin/sh
case "$*" in
'compose version') exit 0 ;;
'ps -a --filter label=com.docker.compose.project.working_dir --format '*) printf '%s' "${FAKE_CONTAINERS:-}" ;;
'ps -a --filter label=com.docker.compose.project='*) p=${4#*=}; printf '%s' "${FAKE_CONTAINERS:-}" | awk -F '\t' -v p="${p#*=}" '$1 == p' ;;
'volume ls -q --filter label=com.docker.compose.project='*) p=${5#*=}; for v in ${FAKE_VOLUMES:-}; do [ "$v" != "${p#*=}" ] || echo "${v}_pgdata"; done ;;
*) exit 1 ;;
esac
`

// TestInstallerSharesNoComposeProject: two installations with one project name would share their data, and removing one
// would remove both. A new one is refused where anything of the name is there; an installed one only where the
// containers belong to another folder that is still there, so that a folder can be moved. Nothing is written.
func TestInstallerSharesNoComposeProject(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	const origin = "https://kelso.example.org:8443"
	const named = "COMPOSE_PROJECT_NAME=kelso\nKELSO_ORIGIN=" + origin + "\n"
	for _, tc := range []struct {
		name string
		// env is the folder's .env ("": a new installation); containers and volumes what Docker has, with HOME for the
		// test's home folder; other whether an installation is in HOME/other.
		env, shell, containers, volumes string
		other                           bool
		refused, says, want             string
	}{
		{name: "new, nothing there", want: "kelso"},
		{name: "new, beside another", containers: "kelso\tHOME/other\n", other: true, refused: "is there already, from HOME/other;", says: "COMPOSE_PROJECT_NAME=kelso-2"},
		{name: "new, beside another, with its own name", shell: "second", containers: "kelso\tHOME/other\n", volumes: "kelso", other: true, want: "second"},
		{name: "new, where a folder was moved away", containers: "kelso\tHOME/kelso\n", refused: "is there already, from HOME/kelso;", says: "If that one was moved"},
		{name: "new, volumes alone", volumes: "kelso", refused: "volumes of a Compose project kelso are there already (kelso_pgdata)", says: "COMPOSE_PROJECT_NAME=kelso-2"},
		{name: "again", env: named, containers: "kelso\tHOME/kelso\n", volumes: "kelso", want: "kelso"},
		{name: "again, after down", env: named, volumes: "kelso", want: "kelso"},
		{name: "moved", env: named, containers: "kelso\tHOME/other\n", volumes: "kelso", want: "kelso", says: "counts as moved from there"},
		{name: "a copy, or two with one name", env: named, containers: "kelso\tHOME/other\n", other: true, refused: "belongs to another folder too, HOME/other;", says: "share their data"},
		{name: "a folder Docker doesn't name", env: named, containers: "kelso\t\n", refused: "belongs to another folder too, unknown to Docker;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "kelso")
			in := func(s string) string { return strings.ReplaceAll(s, "HOME", home) }
			if tc.env != "" {
				writeFile(t, filepath.Join(dir, ".env"), []byte(tc.env))
			}
			if tc.other {
				writeFile(t, filepath.Join(home, "other", "compose.yaml"), nil)
			}
			env := append(installEnv(t, home, r, map[string]string{"docker": projectsDocker, "curl": noListener}), "FAKE_CONTAINERS="+in(tc.containers), "FAKE_VOLUMES="+tc.volumes)
			if tc.shell != "" {
				env = append(env, "COMPOSE_PROJECT_NAME="+tc.shell)
			}
			out, err := runInstaller(t, env, "", "--mode", "compose", "--dir", dir, "--origin", origin, "--answers-from-stdin")
			got, _ := os.ReadFile(filepath.Join(dir, ".env"))
			if err == nil || !strings.Contains(out, in(tc.refused)) || !strings.Contains(out, in(tc.says)) {
				t.Fatalf("installer: %v\n%s", err, out)
			}
			if tc.refused != "" {
				if _, err := os.Stat(filepath.Join(dir, "secrets")); string(got) != tc.env || !os.IsNotExist(err) || !strings.Contains(out, "nothing was written") {
					t.Fatalf("the refusal wrote into the folder: %v\n%s\n%s", err, got, out)
				}
			} else if !strings.HasPrefix(string(got), "COMPOSE_PROJECT_NAME="+tc.want+"\n") {
				t.Fatalf("want the project %s:\n%s\n%s", tc.want, got, out)
			}
		})
	}
	// A folder that this user can't look into may hold the other installation: it doesn't count as gone.
	t.Run("a folder out of sight", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root looks into every folder")
		}
		home := t.TempDir()
		closed := filepath.Join(home, "closed")
		if err := os.Mkdir(closed, 0o000); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(home, "kelso")
		writeFile(t, filepath.Join(dir, ".env"), []byte(named))
		env := append(installEnv(t, home, r, map[string]string{"docker": projectsDocker, "curl": noListener}), "FAKE_CONTAINERS=kelso\t"+closed+"/kelso\n")
		if out, err := runInstaller(t, env, "", "--mode", "compose", "--dir", dir, "--answers-from-stdin"); err == nil || !strings.Contains(out, "belongs to another folder too") {
			t.Fatalf("installer: %v\n%s", err, out)
		}
	})
}

// TestInstallerFindsAnOldComposeProject: an installation from before the host scripts has its project's name in its
// broker's network or on its containers. Where neither tells, the installer asks instead of taking kelso.
func TestInstallerFindsAnOldComposeProject(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	for _, tc := range []struct{ name, network, containers, shell, want string }{
		{"its network", "mine_edge", "", "", "mine"},
		{"its containers", "service:gateway", "other\tHOME/other\nmine\tHOME/kelso\n", "", "mine"},
		{"the variable", "service:gateway", "other\tHOME/other\n", "mine", "mine"},
		{"nothing", "service:gateway", "other\tHOME/other\n", "", ""},
		{"two projects", "service:gateway", "mine\tHOME/kelso\nother\tHOME/kelso\n", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "kelso")
			before := "KELSO_ORIGIN=https://kelso.example.org:8443\nKELSO_BROKER_NETWORK=" + tc.network + "\n"
			writeFile(t, filepath.Join(dir, ".env"), []byte(before))
			env := append(installEnv(t, home, r, map[string]string{"docker": projectsDocker, "curl": noListener}), "FAKE_CONTAINERS="+strings.ReplaceAll(tc.containers, "HOME", home))
			if tc.shell != "" {
				env = append(env, "COMPOSE_PROJECT_NAME="+tc.shell)
			}
			out, err := runInstaller(t, env, "", "--mode", "compose", "--dir", dir, "--answers-from-stdin")
			got, _ := os.ReadFile(filepath.Join(dir, ".env"))
			if tc.want == "" {
				if err == nil || !strings.Contains(out, "cannot tell which Compose project") || string(got) != before {
					t.Fatalf("installer: %v\n%s\n%s", err, got, out)
				}
			} else if !strings.HasPrefix(string(got), "COMPOSE_PROJECT_NAME="+tc.want+"\n") {
				t.Fatalf("want the project %s:\n%s\n%s", tc.want, got, out)
			}
		})
	}
}

// TestInstallerKeepsItsComposeProject: an installation keeps its project's name, which .env holds, also when a later
// run is without the variable or has another; one from before .env held it has the name in its host script.
func TestInstallerKeepsItsComposeProject(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	const old = "#!/bin/sh\nDIR='/x'\n"
	for _, tc := range []struct{ name, env, script, shell, want, says string }{
		{"a later run without the variable", "COMPOSE_PROJECT_NAME=mine\n", old, "", "mine", ""},
		{"a later run with another", "COMPOSE_PROJECT_NAME=mine\n", old, "another", "mine", "keeps its Compose project name mine"},
		{"an older installation with a name", "", old + "export COMPOSE_PROJECT_NAME='mine'\n", "", "mine", ""},
		{"an older installation without one", "", old, "another", "kelso", "keeps its Compose project name kelso"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "kelso")
			const origin = "https://kelso.example.org:8443"
			writeFile(t, filepath.Join(dir, ".env"), []byte(tc.env+"KELSO_ORIGIN="+origin+"\n"))
			writeFile(t, filepath.Join(dir, "kelso-gateway"), []byte(tc.script))
			// docker pulls nothing, which ends the install right after the files are written.
			env := installEnv(t, home, r, map[string]string{"docker": projectsDocker, "curl": noListener})
			if tc.shell != "" {
				env = append(env, "COMPOSE_PROJECT_NAME="+tc.shell)
			}
			out, _ := runInstaller(t, env, "", "--mode", "compose", "--dir", dir, "--answers-from-stdin")
			got, _ := os.ReadFile(filepath.Join(dir, ".env"))
			script, _ := os.ReadFile(filepath.Join(dir, "kelso-gateway"))
			if !strings.Contains(string(got), "COMPOSE_PROJECT_NAME="+tc.want+"\n") || strings.Contains(string(got), "KELSO_BROKER_NETWORK") ||
				strings.Contains(string(script), "export COMPOSE_PROJECT_NAME") || !strings.Contains(out, tc.says) || tc.says == "" && strings.Contains(out, "project name") {
				t.Fatalf("want the project %s:\n%s\n%s\n%s", tc.want, got, script, out)
			}
		})
	}
	t.Run("no name for Compose", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, "kelso")
		env := append(installEnv(t, home, r, map[string]string{"docker": projectsDocker, "curl": noListener}), "COMPOSE_PROJECT_NAME=My Project")
		out, err := runInstaller(t, env, "", "--mode", "compose", "--dir", dir, "--answers-from-stdin")
		if _, statErr := os.Stat(dir); err == nil || !strings.Contains(out, "COMPOSE_PROJECT_NAME takes lower-case letters") || !os.IsNotExist(statErr) {
			t.Fatalf("installer: %v, folder: %v\n%s", err, statErr, out)
		}
	})
}

// TestInstallerRefusesARepository: a repository is no install folder, since removing kelso would remove it too; the
// default folder is where a clone in the home folder lands. An installation that is already in one still updates.
func TestInstallerRefusesARepository(t *testing.T) {
	for _, mode := range []string{"compose", "binary"} {
		for _, mark := range []string{".git/HEAD", "deploy/install.sh"} {
			t.Run(mode+" "+mark, func(t *testing.T) {
				home := t.TempDir()
				dir := filepath.Join(home, "kelso")
				writeFile(t, filepath.Join(dir, mark), nil)
				args := []string{installScript, "--mode", mode, "--release-url", "file:///nonexistent", "--insecure-skip-verify", "--no-prompts"}
				if mode == "binary" {
					args = append(args, "--dir", dir)
				}
				install := func() string {
					cmd := exec.Command("sh", args...) //nolint:gosec // G204: this repository's installer
					cmd.Env = append(os.Environ(), "HOME="+home)
					out, err := cmd.CombinedOutput()
					if err == nil {
						t.Fatalf("installed from a release that isn't there:\n%s", out)
					}
					return string(out)
				}
				if out := install(); !strings.Contains(out, dir+" is a repository") || !strings.Contains(out, "--dir '"+dir+"-install'") {
					t.Fatalf("a repository was accepted as the install folder:\n%s", out)
				}
				if entries, _ := os.ReadDir(dir); len(entries) != 1 {
					t.Fatalf("the refusal wrote into the repository: %v", entries)
				}
				writeFile(t, filepath.Join(dir, "installed"), []byte("version v0.0.0\n"))
				if out := install(); strings.Contains(out, "is a repository") || !strings.Contains(out, "holds a repository beside this installation") {
					t.Fatalf("an installation in a repository gets no update:\n%s", out)
				}
			})
		}
	}
}

// TestInstallerChecksThePort: a port that another program has stops a new install before anything is written, and the
// message names an address that works. An installation that holds its port itself goes on; one whose port somebody else
// took says so, and how to start over only while its database says that it holds nothing and its Compose project is this
// folder's alone. A database that can't be asked is said to be one to look at first.
func TestInstallerChecksThePort(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	go func() {
		for {
			c, err := taken.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := strconv.Itoa(taken.Addr().(*net.TCPAddr).Port)
	origin := "https://localhost:" + port
	hint := regexp.MustCompile(`--origin https://localhost:(\d+)`)
	free := func(t *testing.T, out string) {
		t.Helper()
		m := hint.FindStringSubmatch(out)
		if m == nil || m[1] == port {
			t.Fatalf("no other address is named:\n%s", out)
		}
		l, err := net.Listen("tcp", "127.0.0.1:"+m[1])
		if err != nil {
			t.Fatalf("the address named is taken too: %v", err)
		}
		_ = l.Close()
	}
	for _, mode := range []string{"compose", "binary"} {
		t.Run("new, "+mode, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "kelso")
			out, err := runInstaller(t, installEnv(t, home, r, map[string]string{"docker": projectsDocker}), "", "--mode", mode, "--systemd", "none",
				"--prefix", filepath.Join(home, "bin"), "--dir", dir, "--origin", origin, "--answers-from-stdin")
			if err == nil || !strings.Contains(out, "uses port "+port+" of this computer; nothing was written") {
				t.Fatalf("installer: %v\n%s", err, out)
			}
			free(t, out)
			for _, p := range []string{dir, filepath.Join(home, "bin")} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Fatalf("the refusal wrote %s: %v", p, err)
				}
			}
		})
	}
	t.Run("new, the name is taken too", func(t *testing.T) {
		home := t.TempDir()
		env := append(installEnv(t, home, r, map[string]string{"docker": projectsDocker}), "FAKE_CONTAINERS=kelso\t"+home+"/other\n")
		out, err := runInstaller(t, env, "", "--mode", "compose", "--dir", filepath.Join(home, "kelso"), "--origin", origin, "--answers-from-stdin")
		if err == nil || !strings.Contains(out, "COMPOSE_PROJECT_NAME=kelso-2, and a port of its own, --origin ") {
			t.Fatalf("installer: %v\n%s", err, out)
		}
		free(t, out)
	})
	const ours = "kelso\tDIR\n"
	for _, tc := range []struct {
		name, containers, state, running string
		repo, another                    bool
		// tables is how many of the tables asked for the database has ("": it doesn't answer); used what it says then.
		tables, used string
		says, not    string
	}{
		{name: "half made", containers: ours, tables: "4", used: "f", says: " down -v\n"},
		{name: "half made, another address", containers: ours, tables: "4", used: "f", another: true, says: " down -v\n"},
		{name: "half made, before the database had tables", containers: ours, tables: "0", says: " down -v\n"},
		{name: "joined or enrolled by hand", containers: ours, tables: "4", used: "t", not: "remove"},
		{name: "joined or enrolled by hand, another address", containers: ours, tables: "4", used: "t", another: true, not: "remove"},
		{name: "the database doesn't answer", containers: ours, says: "Look first", not: " down -v"},
		{name: "the database doesn't answer, another address", containers: ours, another: true, says: " up -d postgres\n", not: "rm -r"},
		{name: "some tables are missing", containers: ours, tables: "2", says: "Look first", not: " down -v"},
		{name: "the tables can't be read", containers: ours, tables: "4", says: "Look first", not: " down -v"},
		{name: "half made, in a repository", containers: ours, tables: "4", used: "f", repo: true, not: " down -v"},
		{name: "half made, the name is another folder's too", containers: "kelso\tDIR\nkelso\t/elsewhere\n", tables: "4", used: "f", another: true, not: " down -v"},
		{name: "half made, nothing in Docker", tables: "4", used: "f", not: " down -v"},
		{name: "in use", containers: ours, tables: "4", used: "f", state: "broker joined\n", not: " down -v"},
		{name: "in use, another address", containers: ours, tables: "4", used: "f", state: "broker joined\n", another: true, not: " down -v"},
		{name: "its own gateway runs", containers: ours, running: "abc", not: "another program"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "kelso")
			before := "COMPOSE_PROJECT_NAME=kelso\nKELSO_ORIGIN=" + origin + "\n"
			writeFile(t, filepath.Join(dir, ".env"), []byte(before))
			writeFile(t, filepath.Join(dir, "installed"), []byte(tc.state))
			if tc.repo {
				writeFile(t, filepath.Join(dir, ".git", "HEAD"), nil)
			}
			docker := strings.Replace(projectsDocker, "*) exit 1 ;;", "*' ps -q --status running gateway') printf '%s' \"${FAKE_RUNNING:-}\" ;;\n"+askedDatabase+"*) exit 1 ;;", 1)
			env := append(installEnv(t, home, r, map[string]string{"docker": docker}), "FAKE_CONTAINERS="+strings.ReplaceAll(tc.containers, "DIR", dir), "FAKE_RUNNING="+tc.running, "FAKE_TABLES="+tc.tables, "FAKE_USED="+tc.used)
			args := []string{"--mode", "compose", "--dir", dir, "--answers-from-stdin"}
			refusal := "another program uses port " + port + ", and this installation keeps its address"
			if tc.another {
				args = append(args, "--origin", "https://localhost:1")
				refusal = "--origin cannot change it"
			}
			out, err := runInstaller(t, env, "", args...)
			if err == nil || !strings.Contains(out, tc.says) || tc.not != "" && strings.Contains(out, tc.not) || (tc.running == "") != strings.Contains(out, refusal) {
				t.Fatalf("installer: %v\n%s", err, out)
			}
			if got, _ := os.ReadFile(filepath.Join(dir, ".env")); tc.running == "" && string(got) != before {
				t.Fatalf("the refusal changed .env:\n%s", got)
			}
		})
	}
}

// askedDatabase answers for projectsDocker what start_over asks the database: how many of the tables are there, then whether
// anything is in them. Empty answers are a database that fails.
const askedDatabase = `*' exec -T postgres psql '*to_regclass*) [ -n "${FAKE_TABLES:-}" ] || exit 1; echo "$FAKE_TABLES" ;;
*' exec -T postgres psql '*EXISTS*) [ -n "${FAKE_USED:-}" ] || exit 1; echo "$FAKE_USED" ;;
`

// TestInstallerNamesOnlyItsFiles: the printed removal takes the whole folder only when nothing but the installer's files is
// in it. --dir can be a folder that somebody had before, even a home folder. The commands are run here.
func TestInstallerNamesOnlyItsFiles(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	const origin = "https://kelso.example.org:8443"
	for name, theirs := range map[string][]string{
		"the installer's alone": nil,
		"others beside them":    {"notes.txt", ".profile", "a file; touch SHOULD_NOT_EXIST"},
		"others in its folders": {"secrets/bank.txt", "downloads/holiday.jpg", "ca/theirs.pem", "initdb/20-more.sql"},
		"an ignore file":        {".gitignore"},
		"a pool's files":        {"pool.yaml", "kelso-pool"},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "it's here")
			for _, f := range theirs {
				writeFile(t, filepath.Join(dir, f), []byte("theirs\n"))
			}
			docker := strings.Replace(projectsDocker, "*) exit 1 ;;", askedDatabase+"*) exit 1 ;;", 1)
			env := append(installEnv(t, home, r, map[string]string{"docker": docker, "curl": noListener}), "FAKE_TABLES=4", "FAKE_USED=f")
			// It stops where it would pull the images: its files are there by then.
			if out, err := runInstaller(t, env, "", "--mode", "compose", "--dir", dir, "--origin", origin, "--answers-from-stdin"); err == nil || !strings.Contains(out, "docker compose pull failed") {
				t.Fatalf("installer: %v\n%s", err, out)
			}
			out, err := runInstaller(t, append(env, "FAKE_CONTAINERS=kelso\t"+dir+"\n"), "", "--mode", "compose", "--dir", dir, "--origin", "https://localhost:1", "--answers-from-stdin")
			m := regexp.MustCompile(`(?m)^    ((?:cd .* && )?rm -r .*)$`).FindStringSubmatch(out)
			if err == nil || m == nil {
				t.Fatalf("no command to remove the files: %v\n%s", err, out)
			}
			cmd := exec.Command("sh", "-c", m[1]) //nolint:gosec // G204: the command the installer prints, in this test's folder
			cmd.Dir = home
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", m[1], err, b)
			}
			var left []string
			_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					rel, _ := filepath.Rel(dir, p)
					left = append(left, rel)
				}
				return nil
			})
			slices.Sort(left)
			want := slices.Sorted(slices.Values(theirs))
			if !slices.Equal(left, want) {
				t.Fatalf("%s\nleft %q, want %q", m[1], left, want)
			}
			if _, err := os.Stat(dir); (err == nil) != (len(theirs) > 0) {
				t.Fatalf("the folder: %v", err)
			}
		})
	}
}

// TestInstallerNamesCutOffServices: a service that somebody added to the project and that lived in the gateway's network
// loses it when the gateway's container is made anew. The installer's end names it, with the command that makes it anew,
// and touches nothing. A container in a network that is there, or one of the installer's own, isn't named.
func TestInstallerNamesCutOffServices(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "it's here")
	writeFile(t, filepath.Join(folder, "compose.yaml"), nil)
	writeFile(t, filepath.Join(folder, "pool.yaml"), nil)
	both := folder + "/compose.yaml," + folder + "/pool.yaml"
	quoted := "'" + strings.ReplaceAll(folder, "'", `'\''`) + "'"
	command := "    env -u COMPOSE_PROJECT_NAME docker compose --project-directory " + quoted + " -f " + strings.TrimSuffix(quoted, "'") + "/compose.yaml' -f " +
		strings.TrimSuffix(quoted, "'") + "/pool.yaml' up -d pool\n"
	fns := installerFunc(t, "cut_off", "compose_files", "quoted", "section", "say", "copy_block")
	for name, tc := range map[string]struct{ inspected, says, not string }{
		"a pool from before":       {"container:old\tpool\t" + both + "\n", command, "you started it with"},
		"its files are elsewhere":  {"container:old\tpool\t/gone/compose.yaml,/gone/pool.yaml\n", "you started it with: … up -d pool", "docker compose --project"},
		"no files are noted":       {"container:old\tpool\t\n", "you started it with: … up -d pool", "docker compose --project"},
		"two containers of one":    {"container:old\tpool\t" + both + "\ncontainer:old\tpool\t" + both + "\n", command, ""},
		"in a network of its own":  {"kelso_edge\tpool\t" + both + "\n", "", "pool"},
		"with a container that is": {"container:new\tpool\t" + both + "\n", "", "pool"},
		"the installer's own":      {"container:old\tbroker\t" + folder + "/compose.yaml\n", "", "broker"},
		"nothing else":             {"", "", "Needs your hand"},
	} {
		t.Run(name, func(t *testing.T) {
			bins := fakeBins(t, map[string]string{"docker": `#!/bin/sh
case "$*" in
'ps -a -q --no-trunc') echo new; echo c1 ;;
'ps -a -q --no-trunc --filter label=com.docker.compose.project=kelso-x --filter label=com.docker.compose.oneoff=False') echo new; echo c1 ;;
'inspect --format '*' new c1') printf 'kelso_edge\tgateway\t\n%s' "$FAKE_INSPECTED" ;;
*) echo "fake docker: unexpected $*" >&2; exit 1 ;;
esac
`})
			cmd := exec.Command("sh", "-c", "set -eu\n_BLANK= _SB= _SV= _S0=\n"+fns+`MODE=compose PROJECT=kelso-x; cut_off; echo reached the end`) //nolint:gosec // G204: the installer's own functions
			cmd.Env = []string{"PATH=" + bins + string(os.PathListSeparator) + os.Getenv("PATH"), "DIR=" + folder, "TMP=" + t.TempDir(), "FAKE_INSPECTED=" + tc.inspected}
			b, err := cmd.CombinedOutput()
			out := string(b)
			if err != nil || !strings.HasSuffix(out, "reached the end\n") || !strings.Contains(out, tc.says) || tc.not != "" && strings.Contains(out, tc.not) {
				t.Fatalf("%v\n%s\nwant %q", err, out, tc.says)
			}
			if strings.Count(out, "The service pool") > 1 {
				t.Fatalf("one service is named twice:\n%s", out)
			}
		})
	}
	// The flow reaches it: every run ends with finish.
	if body := installerFunc(t, "finish"); !strings.Contains(body, "cut_off") || strings.Index(body, "cut_off") > strings.Index(body, `section "Done"`) {
		t.Error("finish doesn't name the services that were cut off before its last lines")
	}
}

// TestInstallerKeepsSecretsOutOfARepository: a folder inside somebody's repository is accepted, since a home folder may be
// one, and git sees none of its keys. An ignore file that is there already stays.
func TestInstallerKeepsSecretsOutOfARepository(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	home := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", home}, args...)...) //nolint:gosec // G204: fixed arguments
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	dir := filepath.Join(home, "kelso")
	env := installEnv(t, home, r, map[string]string{"docker": projectsDocker, "curl": noListener})
	args := []string{"--mode", "compose", "--dir", dir, "--answers-from-stdin"}
	out, _ := runInstaller(t, env, "", args...)
	if _, err := os.Stat(filepath.Join(dir, "secrets", "pg_owner")); err != nil {
		t.Fatalf("no install folder: %v\n%s", err, out)
	}
	if seen := git("status", "--porcelain", "--untracked-files=all"); strings.Contains(seen, "kelso/") {
		t.Fatalf("git would take the install folder's files:\n%s", seen)
	}
	own := filepath.Join(dir, ".gitignore")
	writeFile(t, own, []byte("mine\n"))
	_, _ = runInstaller(t, env, "", args...)
	if b, _ := os.ReadFile(own); string(b) != "mine\n" {
		t.Fatalf("the ignore file was replaced: %q", b)
	}
}

// TestInstallerTakesImageIDsOnlyUnverified: an image by its id is for a release built on this machine. A verified one
// could be a download, and nothing it says may pick an image this Docker happens to hold.
func TestInstallerTakesImageIDsOnlyUnverified(t *testing.T) {
	dir := t.TempDir()
	id := "sha256:" + strings.Repeat("c3", 32)
	writeFile(t, filepath.Join(dir, "manifest"), []byte("image kelso-gateway "+id+"\n"))
	bin := fakeBins(t, map[string]string{"docker": "#!/bin/sh\nexit 0\n"})
	for skip, want := range map[string]string{"1": id, "0": "the release names no digest-pinned image for kelso-gateway"} {
		cmd := exec.Command("sh", "-c", installerFunc(t, "die", "matches", "image")+"\nimage kelso-gateway") //nolint:gosec // G204: the installer's own functions
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "TMP="+dir, "MANIFEST=manifest", "SKIP_VERIFY="+skip)
		out, err := cmd.CombinedOutput()
		if (err == nil) != (skip == "1") || !strings.Contains(string(out), want) || skip == "0" && strings.Contains(string(out), id) {
			t.Errorf("SKIP_VERIFY=%s: %v\n%s", skip, err, out)
		}
	}
}

// TestInstallerWithoutRoot: without root, binary mode says that nothing separates the gateway from the broker,
// writes user units without a User=, and refuses system units.
func TestInstallerWithoutRoot(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	home := t.TempDir()
	env := append(installEnv(t, home, r, nil), "XDG_CONFIG_HOME="+filepath.Join(home, "config"))
	args := []string{"--mode", "binary", "--prefix", filepath.Join(home, "bin"), "--dir", filepath.Join(home, "kelso"),
		"--answers-from-stdin"}
	out, _ := runInstaller(t, env, "", append(args, "--systemd", "user")...) // init fails: no database
	if !strings.Contains(out, "WARNING: installing without root: the gateway and the broker run as the same user") {
		t.Fatalf("no warning:\n%s", out)
	}
	// The gateway runs as this user, so the local CA's key is deleted once it signed the certificate.
	checkLocalCA(t, filepath.Join(home, "kelso", "ca", "kelso-ca.pem"), readCert(t, filepath.Join(home, "kelso", "etc", "gateway", "tls_cert.pem")), "localhost", false)
	if !strings.Contains(out, "its key is deleted") {
		t.Fatalf("no note on the deleted CA key:\n%s", out)
	}
	u, err := os.ReadFile(filepath.Join(home, "config", "systemd", "user", "kelso-broker.service"))
	if err != nil || bytes.Contains(u, []byte("User=")) || !bytes.Contains(u, []byte("ReadWritePaths="+filepath.Join(home, "kelso", "broker")+"\n")) {
		t.Fatalf("user unit: %v\n%s", err, u)
	}
	// An upgrade stops the old gateway before it migrates, and migrates nothing if it can't. The set-up fails here, so it says that
	// the gateway is stopped.
	for exit, want := range map[string]string{"0": stopped, "1": "nothing was migrated"} {
		asOlderRelease(t, filepath.Join(home, "kelso", "installed"))
		calls := filepath.Join(t.TempDir(), "calls")
		fake := installEnv(t, home, r, map[string]string{"systemctl": "#!/bin/sh\necho \"$*\" >>" + calls + "\nexit " + exit + "\n"})
		out, _ := runInstaller(t, append(fake, "XDG_CONFIG_HOME="+filepath.Join(home, "config")), "", append(args, "--systemd", "user")...)
		if b, err := os.ReadFile(calls); err != nil || !strings.HasPrefix(string(b), "--user stop kelso-gateway\n") ||
			!strings.Contains(out, want) || exit == "1" && (strings.Contains(out, "Setting up the gateway") || strings.Contains(out, stopped)) {
			t.Errorf("systemctl stop exits with %s: %v %q\n%s", exit, err, b, out)
		}
	}
	// One that was started by hand answers on when its service has stopped.
	asOlderRelease(t, filepath.Join(home, "kelso", "installed"))
	fake := installEnv(t, home, r, map[string]string{"systemctl": "#!/bin/sh\nexit 0\n", "curl": "#!/bin/sh\nexit 0\n"})
	out, err = runInstaller(t, append(fake, "XDG_CONFIG_HOME="+filepath.Join(home, "config")), "", append(args, "--systemd", "user")...)
	if err == nil || !strings.Contains(out, "a gateway still answers") || strings.Contains(out, "Setting up the gateway") {
		t.Errorf("a gateway beside its service: %v\n%s", err, out)
	}
	// Without a service manager the installer asks for the stop, and gives the calls that still run their time.
	asOlderRelease(t, filepath.Join(home, "kelso", "installed"))
	slept := filepath.Join(t.TempDir(), "slept")
	fake = installEnv(t, home, r, map[string]string{"sleep": "#!/bin/sh\necho \"$*\" >>" + slept + "\n"})
	out, _ = runInstaller(t, fake, "", append(args, "--systemd", "none")...)
	if b, err := os.ReadFile(slept); err != nil || string(b) != "35\n" || !strings.Contains(out, "Stop kelso-gateway now") || !strings.Contains(out, stopped) {
		t.Errorf("--systemd none: %v, slept %q\n%s", err, b, out)
	}
	out, err = runInstaller(t, env, "", append(args, "--systemd", "system")...)
	if err == nil || !strings.Contains(out, "--systemd system needs root") {
		t.Fatalf("system units without root: %v\n%s", err, out)
	}
}

// stopped is what the installer says at the end of an upgrade that failed after it stopped the gateway.
const stopped = "The gateway is stopped, and the upgrade isn't finished."

// asOlderRelease makes an install's state that of a release before the one under test, whose gateway was set up.
func asOlderRelease(t *testing.T, state string) {
	t.Helper()
	b, err := os.ReadFile(state)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	kept := regexp.MustCompile(`(?m)^(version|gateway) .*\n`).ReplaceAllString(string(b), "")
	writeFile(t, state, []byte(kept+"gateway "+fakeGID+"\nversion v0.0.0-a\n"))
}

// rootFakes make the installer believe it runs as root (id -u is 0) and record what it would do as root: the
// system users it creates, the ownership it sets, the user each command runs as (runuser runs it as this user) and
// the systemd calls (it starts nothing; the test starts the services from the units). Everything goes to
// FAKE_ROOT_LOG.
func rootFakes(t *testing.T) map[string]string {
	t.Helper()
	id, err := exec.LookPath("id")
	if err != nil {
		t.Fatal(err)
	}
	logged := func(name string) string {
		return "#!/bin/sh\nprintf '" + name + " %s\\n' \"$*\" >>\"$FAKE_ROOT_LOG\"\n"
	}
	return map[string]string{
		"id":        "#!/bin/sh\nif [ \"$*\" = -u ]; then echo 0; exit 0; fi\nexec " + id + " \"$@\"\n",
		"getent":    "#!/bin/sh\nexit 2\n",
		"useradd":   logged("useradd"),
		"chown":     logged("chown"),
		"runuser":   logged("runuser") + "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
		"systemctl": logged("systemctl") + "echo \"fake systemctl: $*\" >&2\n",
	}
}

// unitService reads a systemd unit the installer wrote and returns it and the command that runs the service as
// the unit says: its EnvironmentFile sourced, then its ExecStart.
func unitService(t *testing.T, path string) (string, string) {
	t.Helper()
	u, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	get := func(k string) string {
		m := regexp.MustCompile(`(?m)^` + k + `=(.+)$`).FindSubmatch(u)
		if m == nil {
			t.Fatalf("%s has no %s:\n%s", path, k, u)
		}
		return string(m[1])
	}
	return string(u), "set -a; . " + get("EnvironmentFile") + "; set +a; exec " + get("ExecStart")
}

// TestInstallBinaryMode covers the installer for one person: the one-line installer in binary mode, as root, on a
// clean host (a verified release, an existing Postgres with an empty schema the installer migrates, no certificate
// given so a self-signed one is made). The services get their own system users and systemd units; the owner's
// passkey is enrolled, the broker joins with --binding-only and is approved by the installer, GitHub is
// created on the host with OAuth against the fake, with a read_write ceiling, adopted in the browser and called
// from the CLI. A second run upgrades in place; an older release is refused.
func TestInstallBinaryMode(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	r := newRelease(t)
	// An empty schema: the installer's init runs every migration as the owner (newWorld created the roles).
	empty := testkit.NewMigratedDB(t, fstest.MapFS{})
	sep := "?"
	if strings.Contains(os.Getenv(testkit.EnvPG), "?") {
		sep = "&"
	}
	ownerDSN := os.Getenv(testkit.EnvPG) + sep + "search_path=" + empty.Schema
	home := filepath.Join(w.dir, "host")
	dir, prefix, units := filepath.Join(home, "kelso"), filepath.Join(home, "bin"), filepath.Join(home, "units")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	rootLog := filepath.Join(home, "root.log")
	// The host's environment (the e2e CA trusted for the fakes, the e2e broker's service map) with the fakes first.
	env := []string{"KELSO_RELEASE_URL=file://" + r.dir,
		"KELSO_E2E_SERVICES=" + w.front.ServicesEnv(), "FAKE_ROOT_LOG=" + rootLog, "KELSO_SYSTEMD_UNIT_DIR=" + units,
		"KELSO_DATABASE_URL=" + empty.AppDSN, "KELSO_IDENTITY_DATABASE_URL=" + empty.IdentityDSN,
		"KELSO_MIGRATE_DATABASE_URL=" + ownerDSN,
		"KELSO_HOST_ENV_DIR=" + filepath.Join(home, "hostenv")}
	fake := fakeBins(t, rootFakes(t))
	for _, e := range w.baseEnv(home) {
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			e = "PATH=" + fake + string(os.PathListSeparator) + p
		}
		env = append(env, e)
	}
	answers, answer := io.Pipe()
	t.Cleanup(func() { _ = answer.Close() })
	args := []string{installScript, "--mode", "binary", "--origin", w.origin, "--dir", dir, "--prefix", prefix,
		"--answers-from-stdin"}
	// --listen binds the gateway to the one address given; the readiness check connects there. The installer refuses a port
	// that somebody listens on.
	w.releasePort()
	inst := w.start("install.sh", env, answers, "sh", append(args, "--listen", w.listen)...)

	// 3. init ran (the migrations on the empty schema); the gateway's unit is started.
	w.waitOutput(inst, regexp.MustCompile(`(fake systemctl: restart kelso-gateway)`), 120*time.Second)
	w.gid = w.waitOutput(inst, reGID, time.Second)
	gwUnit, gwRun := unitService(t, filepath.Join(units, "kelso-gateway.service"))
	brUnit, brRun := unitService(t, filepath.Join(units, "kelso-broker.service"))
	for unit, want := range map[string][]string{
		gwUnit: {"User=kelso-gateway", "ReadWritePaths=" + filepath.Join(dir, "gateway"),
			"InaccessiblePaths=" + filepath.Join(dir, "broker") + " " + filepath.Join(dir, "etc", "broker")},
		brUnit: {"User=kelso-broker", "ReadWritePaths=" + filepath.Join(dir, "broker"),
			"InaccessiblePaths=" + filepath.Join(dir, "gateway") + " " + filepath.Join(dir, "etc", "gateway")},
	} {
		for _, line := range append(want, "StartLimitIntervalSec=0", "Restart=on-failure", "RestartSec=5s", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict",
			"ProtectHome=yes", "SystemCallFilter=@system-service", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6") {
			if !strings.Contains(unit, line+"\n") {
				t.Errorf("unit lacks %s:\n%s", line, unit)
			}
		}
	}
	// No certificate was given: the gateway serves one signed by the installer's local CA, which the browser and
	// the CLI here are told to trust (as the owner would import it).
	checkLocalCA(t, filepath.Join(dir, "ca", "kelso-ca.pem"), readCert(t, filepath.Join(dir, "etc", "gateway", "tls_cert.pem")), "localhost", true)
	self, err := os.ReadFile(filepath.Join(dir, "ca", "kelso-ca.pem"))
	if err != nil || !w.roots.AppendCertsFromPEM(self) {
		t.Fatalf("local CA: %v", err)
	}
	w.caFile = w.file("ca.pem", append(append([]byte{}, w.ca.PEM...), self...))
	w.gateway = w.start("kelso-gateway (installed unit)", w.baseEnv(dir), nil, "sh", "-c", gwRun)

	// 4. the owner enrols at the URL the installer prints once it saw the gateway answer.
	w.enrol = w.waitOutput(inst, reEnrol, 60*time.Second)
	if got := w.waitOutput(inst, regexp.MustCompile(`(?m)^    (https://\S+/enrol)$`), time.Second); got != w.origin+"/enrol" {
		t.Fatalf("enrol URL %q", got)
	}
	w.waitOutput(inst, regexp.MustCompile(`(Joining the broker on this host)`), 60*time.Second)
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b

	// 3-5. init minted the first join token (16 Install, steps 3-4) and no recovery key (ADR-0045); the installer
	// joins the broker with the token, untyped and unprinted (only its id), and approves exactly this broker itself once
	// the owner has enrolled, so that the broker pins the owner's passkey.
	w.waitOutput(inst, regexp.MustCompile(`Join token (join_[a-z0-9]+) \(single use\), used now\.`), 30*time.Second)
	initOut := inst.Out.String()
	if strings.Contains(initOut, "kelso-recovery") || strings.Contains(initOut, "kelso_join_") {
		t.Fatalf("the installer printed a recovery key or a join token:\n%s", initOut)
	}
	jc := regexp.MustCompile(`Join token (join_[a-z0-9]+) `).FindStringSubmatch(initOut)
	gid, err := gatewayid.ParseFingerprint(w.gid)
	if err != nil {
		t.Fatal(err)
	}
	tok := joinToken{ID: jc[1], GatewayIdentity: base64.RawURLEncoding.EncodeToString(gid)}
	h := &brokerHost{w: w, dir: filepath.Join(dir, "broker")}
	w.installerApproves(b, h, tok, inst)
	w.waitOutput(inst, regexp.MustCompile(`(Pinned )`), 5*time.Second)
	w.waitOutput(inst, regexp.MustCompile(`(fake systemctl: restart kelso-broker)`), 30*time.Second)
	h.run = w.start("kelso-broker (installed unit)", h.env(), nil, "sh", "-c", brRun)
	waitFor(t, "the broker to connect", 30*time.Second, func() bool { return w.brokerConnected(b, h.id) })

	_ = answer.Close() // nothing is asked any more: exec waits for its stdin to close
	select {
	case <-inst.Done:
	case <-time.After(60 * time.Second):
		t.Fatalf("the installer didn't finish:\n%s", inst.Out.String())
	}
	if inst.Err != nil || !regexp.MustCompile(`(?s)\nFor later\nSign in with the CLI:\n\n    \S+/kelso login --gateway \S+ --gateway-identity kelso-gw:[a-z2-7]+ --tls-binding-only\n.*\nDone\nOpen kelso:\n\n    https://\S+\n\nNext, on Home: [^\n]+\n\n    https://\S+/connections/new\?for_agent=1\s*$`).MatchString(inst.Out.String()) {
		t.Fatalf("installer (the local CA: the CLI trusts the binding): %v\n%s", inst.Err, inst.Out.String())
	}
	if !strings.Contains(inst.Out.String(), "Website accounts (optional, on Linux with Docker):\n\n    "+prefix+"/kelso browser setup --gateway "+w.origin+" --gateway-identity "+w.gid+" --tls-binding-only\n") {
		t.Fatalf("installer omitted the browser setup handoff:\n%s", inst.Out.String())
	}
	// What it did as root: two system users, each owning its state; every command as the service's user; the
	// broker joined with --binding-only (a self-signed gateway); no database URL on any command line.
	rl, err := os.ReadFile(rootLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"useradd --system --user-group --no-create-home --home-dir " + filepath.Join(dir, "gateway"),
		"useradd --system --user-group --no-create-home --home-dir " + filepath.Join(dir, "broker"),
		"chown kelso-gateway:kelso-gateway " + filepath.Join(dir, "gateway") + "\n",
		"chown kelso-broker:kelso-broker " + filepath.Join(dir, "broker") + "\n",
		"chown root:kelso-gateway " + filepath.Join(dir, "etc", "gateway", "tls_cert.pem"),
		"runuser -u kelso-gateway -- " + filepath.Join(prefix, "kelso-gateway") + " init --json --origin " + w.origin + "\n",
		"runuser -u kelso-broker -- " + filepath.Join(prefix, "kelso-broker") + " join --gateway " + w.origin,
		" --binding-only --allow-changes\n",
		"runuser -u kelso-broker -- " + filepath.Join(prefix, "kelso-broker") + " manage set confirmed\n",
	} {
		if !bytes.Contains(rl, []byte(want)) {
			t.Errorf("as root, the installer didn't %q:\n%s", want, rl)
		}
	}
	if bytes.Contains(rl, []byte("postgres://")) {
		t.Errorf("a database URL went on a command line:\n%s", rl)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "etc", "gateway", "gateway.env")); bytes.Contains(b, []byte("postgres://")) ||
		!bytes.Contains(b, []byte("KELSO_DATABASE_URL_FILE='"+filepath.Join(dir, "etc", "gateway", "database_url")+"'")) {
		t.Errorf("gateway.env holds the database URL or doesn't name its file:\n%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "etc", "gateway", "gateway.env")); !bytes.Contains(b,
		[]byte("KELSO_IDENTITY_DATABASE_URL_FILE='"+filepath.Join(dir, "etc", "gateway", "identity_database_url")+"'")) {
		t.Errorf("gateway.env doesn't name the identity database URL's file:\n%s", b)
	}
	// The CLI builds of the release, for the web admin's Connect page, checked against the manifest.
	if b, _ := os.ReadFile(filepath.Join(dir, "etc", "gateway", "gateway.env")); !bytes.Contains(b, []byte("KELSO_CLI_DOWNLOADS='"+filepath.Join(dir, "downloads")+"'")) {
		t.Errorf("gateway.env doesn't name the CLI downloads:\n%s", b)
	}
	if v, err := os.ReadFile(filepath.Join(dir, "downloads", "VERSION")); err != nil || len(v) == 0 {
		t.Errorf("no CLI downloads: %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "downloads", "*_*", "kelso")); len(m) == 0 {
		t.Error("the CLI downloads hold no build")
	}
	for _, name := range []string{"LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt"} {
		want, _ := os.ReadFile(filepath.Join(r.dir, "licenses", name))
		if got, err := os.ReadFile(filepath.Join(dir, "downloads", "licenses", name)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("the CLI downloads' %s: %v", name, err)
		}
	}
	if !bytes.Contains(rl, []byte("chown root:kelso-gateway "+filepath.Join(dir, "etc", "gateway", "database_url"))) {
		t.Errorf("etc/gateway/database_url is not the gateway user's:\n%s", rl)
	}
	// The env files are the services' groups' to read, so a host command run as the service's user (or as root,
	// which kelso-broker drops to its state's owner) finds the install; the shared directory is root's, 0755.
	for _, want := range []string{"chown root:kelso-gateway " + filepath.Join(dir, "etc", "gateway", "gateway.env"),
		"chown root:kelso-broker " + filepath.Join(dir, "etc", "broker", "broker.env"),
		"chown root:root " + filepath.Join(home, "hostenv")} {
		if !bytes.Contains(rl, []byte(want)) {
			t.Errorf("as root, the installer didn't %q:\n%s", want, rl)
		}
	}
	if fi, err := os.Stat(filepath.Join(home, "hostenv")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the host env directory: %v, want mode 755", err)
	}
	for path, mode := range map[string]os.FileMode{"gateway": 0o700, "broker": 0o700, "etc/gateway": 0o750,
		"etc/broker": 0o750, "etc/gateway/gateway.env": 0o640, "etc/broker/broker.env": 0o640,
		"etc/gateway/tls_key.pem": 0o640, "etc/gateway/database_url": 0o640,
		"etc/gateway/identity_database_url": 0o640, "installed": 0o600} {
		if fi, err := os.Stat(filepath.Join(dir, path)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, want mode %o", path, err, mode)
		}
	}

	// GitHub on this host, with the operator's own commands: the owner adopts it, and its ceiling stays what the host set.
	if c := w.addGitHubAtBroker(b, h, "github"); c.AccountID == nil || *c.AccountID != "583231" || c.StoredCeiling == nil || c.StoredCeiling.Access != "read_write" {
		t.Fatalf("adopted connection %+v", c)
	}
	cli := w.newCLI("owner-cli")
	cli.login(b)
	out := cli.must("", "call", "github.issue.list", "--account", "github", "--json", "--input", `{"owner":"kelso-test","name":"widgets"}`)
	if !json.Valid([]byte(out)) || !strings.Contains(out, "Crash on start") {
		t.Fatalf("issue list through the installed broker:\n%s", out)
	}

	// The host commands find the install's environment without it being sourced (pkg/hostenv).
	hostEnv := append(w.baseEnv(home), "KELSO_HOST_ENV_DIR="+filepath.Join(home, "hostenv"))
	if out, errOut, err := w.run("kelso-gateway admin enrol-code", hostEnv, "", filepath.Join(prefix, "kelso-gateway"),
		"admin", "enrol-code", "--yes"); err != nil || !strings.Contains(out+errOut, "code") {
		t.Fatalf("admin enrol-code without the env file sourced: %v\n%s%s", err, out, errOut)
	}
	if out, errOut, err := w.run("kelso-broker status", hostEnv, "", filepath.Join(prefix, "kelso-broker"), "status"); err != nil ||
		!strings.Contains(out, h.id) {
		t.Fatalf("kelso-broker status without the env file sourced: %v\n%s%s", err, out, errOut)
	}

	gwEnv := filepath.Join(dir, "etc", "gateway", "gateway.env")
	if b, _ := os.ReadFile(gwEnv); !bytes.Contains(b, []byte("KELSO_LISTEN='"+w.listen+"'\n")) {
		t.Errorf("gateway.env doesn't listen on --listen %s:\n%s", w.listen, b)
	}
	// A re-run without --listen keeps the address the installed gateway listens on (here every interface, which
	// is not the default for a localhost origin).
	everywhere := ":" + w.listen[strings.LastIndex(w.listen, ":")+1:]
	if b, err := os.ReadFile(gwEnv); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(gwEnv, bytes.ReplaceAll(b, []byte("'"+w.listen+"'"), []byte("'"+everywhere+"'")), 0o600); err != nil { //nolint:gosec // G703: a file in the test install's config dir
		t.Fatal(err)
	}

	// A second run upgrades in place: same identity, init again (the migrations are applied already), no new join,
	// the services restarted (the fake systemctl leaves them running).
	before, err := os.ReadFile(filepath.Join(prefix, "kelso-gateway"))
	if err != nil {
		t.Fatal(err)
	}
	// It reuses the stored database URLs and, the release being the same, asks for no migration URL either.
	var rerunEnv []string
	for _, e := range env {
		if !strings.HasPrefix(e, "KELSO_DATABASE_URL=") && !strings.HasPrefix(e, "KELSO_IDENTITY_DATABASE_URL=") &&
			!strings.HasPrefix(e, "KELSO_MIGRATE_DATABASE_URL=") {
			rerunEnv = append(rerunEnv, e)
		}
	}
	// The re-run names no --origin (the installed one is kept, not the default), and the operator added settings
	// to both env files (they are kept, and the services start with them).
	var rerunArgs []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--origin" {
			i++
			continue
		}
		rerunArgs = append(rerunArgs, args[i])
	}
	brEnv := filepath.Join(dir, "etc", "broker", "broker.env")
	for p, line := range map[string]string{gwEnv: "KELSO_ADMIN_SESSION_MAX='4h'\n", brEnv: "KELSO_BROKER_LOG_LEVEL=debug\n"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append(b, line...), 0o600); err != nil { //nolint:gosec // G703: a file in the test install's config dir
			t.Fatal(err)
		}
	}
	certBefore, err := os.ReadFile(filepath.Join(dir, "etc", "gateway", "tls_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	rerun, rerunErr, err := w.run("install.sh (again)", rerunEnv, "", "sh", rerunArgs...)
	if rerun += rerunErr; err != nil || !strings.Contains(rerun, "Already on kelso v0.0.0-e2e\nGateway identity: "+w.gid+"\n") || !strings.Contains(rerun, "\n\nDone\nOpen kelso:\n\n    "+w.origin+"\n") ||
		strings.Contains(rerun, "Join command") || !strings.Contains(rerun, "fake systemctl: restart kelso-broker") ||
		strings.Contains(rerun, "database URL") {
		t.Fatalf("re-run: %v\n%s", err, rerun)
	}
	if !w.brokerConnected(b, h.id) {
		t.Fatal("the broker is no longer connected after the re-run")
	}
	if b, _ := os.ReadFile(gwEnv); !bytes.Contains(b, []byte("KELSO_LISTEN='"+everywhere+"'\n")) {
		t.Errorf("the re-run changed where the gateway listens:\n%s", b)
	}
	if b, _ := os.ReadFile(gwEnv); !bytes.Contains(b, []byte("KELSO_ORIGIN='"+w.origin+"'\n")) ||
		bytes.Count(b, []byte("KELSO_ADMIN_SESSION_MAX='4h'\n")) != 1 || !strings.Contains(rerun, "Keeping the installed origin "+w.origin) {
		t.Errorf("the re-run without --origin changed the origin or dropped the operator's line:\n%s", b)
	}
	if b, _ := os.ReadFile(brEnv); bytes.Count(b, []byte("KELSO_BROKER_LOG_LEVEL=debug\n")) != 1 {
		t.Errorf("the re-run dropped the operator's broker line:\n%s", b)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "etc", "gateway", "tls_cert.pem")); !bytes.Equal(certBefore, after) {
		t.Error("the re-run replaced the gateway's certificate")
	}

	// An older release is refused and leaves the installed binaries alone.
	old := newRelease(t)
	old.version = "v0.0.0-a"
	old.copy(t, "kelso-gateway", bins.brokerDefault, "kelso-gateway_"+runtime.GOOS+"_"+runtime.GOARCH)
	old.sign(t, old.manifest(t, nil))
	out, errOut, err := w.run("install.sh (older)", append(env, "KELSO_RELEASE_URL=file://"+old.dir), "", "sh", args...)
	if err == nil || !strings.Contains(errOut, "refusing to downgrade") {
		t.Fatalf("downgrade: %v\n%s%s", err, out, errOut)
	}
	if after, _ := os.ReadFile(filepath.Join(prefix, "kelso-gateway")); !bytes.Equal(before, after) {
		t.Fatal("the refused downgrade replaced kelso-gateway")
	}
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("%s is not PEM", path)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// writeExpiringCert replaces path with a self-signed certificate (and its key file beside it) that ends in d.
func writeExpiringCert(t *testing.T, path string, d time.Duration) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(d)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // G306: the installer's own mode for it
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "tls_key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o644); err != nil { //nolint:gosec // G306: as above
		t.Fatal(err)
	}
}

// TestInstallerVersionOrder: the installer's upgrade check orders versions by SemVer 2.0 precedence, so make dist's
// v0.0.0-dev.<commit time>.g<commit> builds of later commits are upgrades, not downgrades.
func TestInstallerVersionOrder(t *testing.T) {
	script, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?ms)^older\(\) \{.*?^\}\n`).Find(script)
	if fn == nil {
		t.Fatal("no older() in install.sh")
	}
	for _, c := range []struct {
		a, b  string
		older bool
	}{
		{"v0.0.0-dev.20261206091200.gabc", "v0.0.0-dev.20261207000000.g000", true},
		{"v0.0.0-dev.20261207000000.g000", "v0.0.0-dev.20261206091200.gabc", false},
		{"v0.0.0-dev.20261206091200.gabc", "v0.0.0-dev.20261206091200.gabc.dirty", true},
		// The format before commit times, v0.0.0-dev.<sha>, sorts below every dev.<time> build.
		{"v0.0.0-dev.e9baa8736319", "v0.0.0-dev.20261206091200.gabc", true},
		{"v0.0.0-dev.20261206091200.gabc", "v0.0.0-dev.e9baa8736319", false},
		{"v0.0.0-dev.123456789012", "v0.0.0-dev.20261206091200.gabc", true},
		{"v0.0.0-dev.e9baa8736319", "v0.1.0", true},
		{"v1.0.0-alpha", "v1.0.0-alpha.1", true},
		{"v1.0.0-alpha.1", "v1.0.0-alpha.beta", true},
		{"v1.0.0-alpha.beta", "v1.0.0-beta", true},
		{"v1.0.0-beta.2", "v1.0.0-beta.11", true},
		{"v1.0.0-beta.11", "v1.0.0-rc.1", true},
		{"v1.0.0-rc.1", "v1.0.0", true},
		{"v1.0.0", "v1.0.0-rc.1", false},
		{"v1.2.3", "v1.2.3", false},
		{"v1.2.3", "v1.10.0", true},
	} {
		err := exec.Command("sh", "-c", string(fn)+`older "$1" "$2"`, "sh", c.a, c.b).Run() //nolint:gosec // G204: the installer's own function
		if got := err == nil; got != c.older {
			t.Errorf("older %s %s = %v, want %v", c.a, c.b, got, c.older)
		}
	}
}

// TestInstallerTmpExec: a temporary directory programs can't run from (a noexec /tmp) is named as such, not reported
// as a signature that doesn't verify. An unprivileged test can't mount noexec, so a directory where the probe should
// be stands in for it: the probe can't run either way.
func TestInstallerTmpExec(t *testing.T) {
	fns := installerFunc(t, "die", "check_tmp_exec")
	run := func(tmp string) (string, error) {
		out, err := exec.Command("sh", "-c", fns+`TMP=$1; check_tmp_exec; echo ok`, "sh", tmp).CombinedOutput() //nolint:gosec // G204: the installer's own functions
		return string(out), err
	}
	if out, err := run(t.TempDir()); err != nil || !strings.Contains(out, "ok") {
		t.Fatalf("a directory programs run from: %v\n%s", err, out)
	}
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, "exec-test"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := run(tmp); err == nil || !strings.Contains(out, "noexec mount") || !strings.Contains(out, "TMPDIR") || strings.Contains(out, "ok") {
		t.Fatalf("a directory programs can't run from: %v\n%s", err, out)
	}

	// Only kelso-verify must run from $TMP: the probe is called from fetch_verifier and nowhere else. A binary install
	// with a noexec /tmp (hardened hosts, Docker's --tmpfs) asks the release's broker whether the origin resolves,
	// and when it can't run, getent answers (TestInstallerHostChecks); a probe before that refused those installs.
	script, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	calls := regexp.MustCompile(`(?m)^\s+check_tmp_exec\s*$`).FindAllIndex(script, -1)
	verifier := installerFunc(t, "fetch_verifier")
	if len(calls) != 1 || !regexp.MustCompile(`(?m)^\s+check_tmp_exec\s*$`).MatchString(verifier) {
		t.Fatalf("check_tmp_exec is called %d times, want once, in fetch_verifier", len(calls))
	}
}

// installerFunc returns the named shell functions of install.sh, for a test that runs them alone.
func installerFunc(t *testing.T, names ...string) string {
	t.Helper()
	script, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, name := range names {
		fn := regexp.MustCompile(`(?ms)^` + name + `\(\) \{.*?^\}\n`).Find(script)
		if fn == nil {
			fn = regexp.MustCompile(`(?m)^` + name + `\(\) \{.*\}\n`).Find(script) // a one-line function
		}
		if fn == nil {
			t.Fatalf("no %s() in install.sh", name)
		}
		out.Write(fn)
	}
	return out.String()
}

// Gaps a real root install showed: a root shell without sbin on PATH (systemd-run, cron), a host that can't resolve
// the origin's own name (a tailnet name with MagicDNS off there), and output redirected to a file the caller's
// umask 022 made world-readable while it holds the enrol code.
func TestInstallerHostChecks(t *testing.T) {
	// sbin is appended to PATH before anything runs, after what the caller set.
	script, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	pathLines := regexp.MustCompile(`(?m)^PATH=.*\nexport PATH\n`).Find(script)
	if pathLines == nil {
		t.Fatal("install.sh sets no PATH")
	}
	out, err := exec.Command("env", "-i", "PATH=/usr/bin:/bin", "/bin/sh", "-c", string(pathLines)+`printf %s "$PATH"`).Output() //nolint:gosec // G204: the installer's own lines
	if err != nil || string(out) != "/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin" {
		t.Fatalf("PATH: %q %v", out, err)
	}

	// A name the broker's resolver (kelso-broker resolve) can't resolve stops the install and names the fix, with the
	// address the gateway listens on; a --listen host name is resolved the same way. When the broker can't run (a
	// noexec temporary directory), the system's resolver (getent) answers; only when nothing can tell does the
	// install go on.
	broker := filepath.Join(fakeBins(t, map[string]string{"kelso-broker": `#!/bin/sh
[ "$1" = resolve ] || exit 2
case $2 in
known.example) echo 192.0.2.1 ;;
gw.lan) echo 192.0.2.9; echo fd00::9 ;;
flaky.example) echo "lookup $2: i/o timeout" >&2; exit 3 ;;
*) echo "lookup $2: no such host" >&2; exit 1 ;;
esac
`}), "kelso-broker")
	fns := installerFunc(t, "warn", "die", "matches", "host_addr", "origin_resolves")
	path := "PATH=/usr/bin:/bin"
	resolve := func(bin, host, listen string) (string, error) {
		cmd := exec.Command("sh", "-c", fns+`HOST=$2 LISTEN=$3; origin_resolves "$1" && echo resolves`, "sh", bin, host, listen) //nolint:gosec // G204: the installer's own functions
		cmd.Env = []string{path}
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	// An address literal is not looked up (the fake broker resolves neither): a bracketed IPv6 origin keeps its
	// brackets in HOST, which no resolver accepts.
	for _, host := range []string{"known.example", "[fd7a::1]", "192.0.2.7"} {
		if got, err := resolve(broker, host, ""); err != nil || !strings.Contains(got, "resolves") || strings.Contains(got, "Could not check") {
			t.Errorf("%s: %v\n%s", host, err, got)
		}
	}
	for listen, ip := range map[string]string{"": "127.0.0.1", ":8443": "127.0.0.1", "100.64.0.7:8443": "100.64.0.7",
		"[fd7a::1]:8443": "fd7a::1", "gw.lan:8443": "192.0.2.9"} {
		got, err := resolve(broker, "gw.tail0000.ts.net", listen)
		if err == nil || !strings.Contains(got, "can't resolve gw.tail0000.ts.net") || !strings.Contains(got, "MagicDNS") ||
			!strings.Contains(got, "echo '"+ip+" gw.tail0000.ts.net' >>/etc/hosts") {
			t.Errorf("listen %q: %v\n%s", listen, err, got)
		}
	}
	if got, err := resolve(broker, "gw.tail0000.ts.net", "nowhere.lan:8443"); err == nil || strings.Contains(got, ">>/etc/hosts") ||
		!strings.Contains(got, "nowhere.lan doesn't resolve here either") {
		t.Errorf("a --listen name that doesn't resolve: %v\n%s", err, got)
	}
	// A DNS failure other than "no such host" (a timeout, SERVFAIL) may pass: a warning, not a stop.
	if got, err := resolve(broker, "flaky.example", ""); err != nil || !strings.Contains(got, "DNS lookup of flaky.example failed") {
		t.Errorf("a failing lookup: %v\n%s", err, got)
	}
	// A broker that can't run (exit 126, like one in a noexec /tmp): getent answers, for a name it knows and one it doesn't.
	noexec := filepath.Join(t.TempDir(), "kelso-broker")
	if err := os.WriteFile(noexec, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("getent"); err == nil {
		// Checked by getent is checked: no "couldn't check" warning (the broker's exit code must not leak into it).
		if got, err := resolve(noexec, "localhost", ""); err != nil || !strings.Contains(got, "resolves") || strings.Contains(got, "Could not check") {
			t.Errorf("a broker that can't run, localhost by getent: %v\n%s", err, got)
		}
		if got, err := resolve(noexec, "gw.tail0000.ts.net", ""); err == nil || !strings.Contains(got, "echo '127.0.0.1 gw.tail0000.ts.net' >>/etc/hosts") {
			t.Errorf("a broker that can't run, an unknown name by getent: %v\n%s", err, got)
		}
	}
	// Neither the broker nor getent: the install goes on, saying it couldn't check.
	path = "PATH=" + t.TempDir()
	if got, err := resolve("/nonexistent/kelso-broker", "gw.tail0000.ts.net", ""); err != nil || !strings.Contains(got, "Could not check") {
		t.Errorf("nothing to ask: %v\n%s", err, got)
	}
	path = "PATH=/usr/bin:/bin"

	// The hint names the command that works on this install: as root, sudo with the full path (kelso-gateway then
	// acts as the gateway's user); without root, the path; in compose mode, the gateway's image.
	hint := installerFunc(t, "gw_host_command")
	for _, c := range []struct{ mode, root, want string }{
		{"binary", "1", "sudo /usr/local/bin/kelso-gateway"},
		{"binary", "0", "/usr/local/bin/kelso-gateway"},
		{"compose", "1", "/root/kelso/kelso-gateway"},
	} {
		out, err := exec.Command("sh", "-c", hint+`MODE=$1 ROOT=$2 PREFIX=/usr/local/bin DIR=/root/kelso; gw_host_command`, "sh", c.mode, c.root).Output() //nolint:gosec // G204: the installer's own function
		if err != nil || string(out) != c.want {
			t.Errorf("%s root=%s: %q %v", c.mode, c.root, out, err)
		}
	}

	// Output to a file becomes 0600 before anything is printed, even when the caller's umask made it 0644. Linux only.
	if runtime.GOOS == "linux" {
		log := filepath.Join(t.TempDir(), "install.log")
		f, err := os.OpenFile(log, os.O_CREATE|os.O_WRONLY, 0o644) //nolint:gosec // G302: the world-readable file the caller's umask makes
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Chmod(0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", installScript, "--no-such-flag") //nolint:gosec // G204: this repository's installer
		cmd.Stdout, cmd.Stderr = f, f
		_ = cmd.Run()
		_ = f.Close()
		if fi, err := os.Stat(log); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("the output file: %v %v", fi.Mode(), err)
		}
	}
}

// checkLocalCA checks the installer's local CA, what browsers are told to trust (deploy/README.md, Trusting the
// local CA): a CA certificate (CA:true, pathlen 0, keyCertSign, which Firefox and NSS require for an authority) limited
// to server certificates (EKU serverAuth) for host and the names under it, and leaf verifying under it for host. With
// keyKept the key is there, readable by its owner alone, and what it signs for another purpose or name is refused;
// without, the key is gone.
func checkLocalCA(t *testing.T, caFile string, leaf *x509.Certificate, host string, keyKept bool) *x509.Certificate {
	t.Helper()
	ca := readCert(t, caFile)
	if !ca.IsCA || !ca.BasicConstraintsValid || ca.MaxPathLen != 0 || !ca.MaxPathLenZero || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!ca.PermittedDNSDomainsCritical || !slices.Equal(ca.PermittedDNSDomains, []string{host}) || len(ca.ExcludedIPRanges) != 2 {
		t.Fatalf("local CA: CA %v pathlen %d/%v usage %v constraints %v %v %v", ca.IsCA, ca.MaxPathLen, ca.MaxPathLenZero, ca.KeyUsage,
			ca.PermittedDNSDomainsCritical, ca.PermittedDNSDomains, ca.ExcludedIPRanges)
	}
	if !slices.Equal(ca.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || len(ca.UnknownExtKeyUsage) != 0 {
		t.Fatalf("local CA: EKU %v %v, want serverAuth only", ca.ExtKeyUsage, ca.UnknownExtKeyUsage)
	}
	keyFile := filepath.Join(filepath.Dir(caFile), "kelso-ca.key")
	if fi, err := os.Stat(filepath.Dir(caFile)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s: %v, want mode 700", filepath.Dir(caFile), err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
		t.Fatalf("the certificate doesn't verify under the local CA for %s: %v", host, err)
	}
	if leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("leaf: CA %v, EKU %v", leaf.IsCA, leaf.ExtKeyUsage)
	}
	// Two installations' CAs for one host differ in name, which is how browsers and certutil list them.
	if !regexp.MustCompile(`^kelso local CA for ` + regexp.QuoteMeta(host) + ` \([0-9a-f]{8}\)$`).MatchString(ca.Subject.CommonName) {
		t.Errorf("local CA subject %q", ca.Subject.CommonName)
	}
	if !keyKept {
		if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
			t.Fatalf("%s: %v, want it deleted", keyFile, err)
		}
		return ca
	}
	if fi, err := os.Stat(keyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s: %v, want mode 600", keyFile, err)
	}
	b, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("%s: no PEM", keyFile)
	}
	caKey, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// What a stolen CA key could try: a code-signing or S/MIME certificate, or a server certificate for another name.
	misuse := func(name string, eku x509.ExtKeyUsage, opts x509.VerifyOptions) {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{eku}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		opts.Roots = roots
		if _, err := c.Verify(opts); err == nil {
			t.Fatalf("a %v certificate for %s signed by the local CA verifies", eku, name)
		}
	}
	misuse(host, x509.ExtKeyUsageCodeSigning, x509.VerifyOptions{KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
	misuse(host, x509.ExtKeyUsageEmailProtection, x509.VerifyOptions{KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}})
	misuse("evil.example", x509.ExtKeyUsageServerAuth, x509.VerifyOptions{DNSName: "evil.example"})
	return ca
}

// TestInstallerUnverifiedDatabase: binary mode accepts an unverified connection to a database on another host only when
// told to, a re-run keeps the choice, and anything but true or false is refused.
func TestInstallerUnverifiedDatabase(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	home := t.TempDir()
	dir := filepath.Join(home, "kelso")
	const setting = "KELSO_DATABASE_ALLOW_UNVERIFIED_TLS"
	origin := "https://" + freeAddr(t)
	run := func(url string, extra ...string) (string, string) {
		env := append(installEnv(t, home, r, nil), "XDG_CONFIG_HOME="+filepath.Join(home, "config"), "KELSO_DATABASE_URL="+url)
		out, _ := runInstaller(t, append(env, extra...), "", "--mode", "binary", "--systemd", "none", "--prefix",
			filepath.Join(home, "bin"), "--dir", dir, "--origin", origin, "--answers-from-stdin")
		b, _ := os.ReadFile(filepath.Join(dir, "etc", "gateway", "gateway.env"))
		return out, string(b)
	}
	const remote = "postgres://kelso_app:x@db.invalid/kelso"
	if out, _ := run(remote, setting+"=yes"); !strings.Contains(out, setting+" is true or false") {
		t.Fatalf("a malformed setting:\n%s", out)
	}
	if out, env := run(remote); !strings.Contains(out, "sslmode=verify-full") || !strings.Contains(env, setting+"='false'\n") {
		t.Fatalf("an unverified remote database:\n%s\n%s", out, env)
	}
	if out, env := run(remote + "?sslmode=verify-full"); strings.Contains(out, "is not verified") {
		t.Fatalf("a verified remote database:\n%s\n%s", out, env)
	}
	for _, extra := range [][]string{{setting + "=true"}, nil} { // nil: a re-run keeps it
		if out, env := run(remote, extra...); strings.Contains(out, "is not verified") || strings.Count(env, setting) != 1 ||
			!strings.Contains(env, setting+"='true'\n") {
			t.Fatalf("allowed (%v):\n%s\n%s", extra, out, env)
		}
	}
	if _, env := run(remote, setting+"=false"); !strings.Contains(env, setting+"='false'\n") {
		t.Fatalf("turned off again:\n%s", env)
	}
}

// TestInstallerRerunKeepsSettings: what a real upgrade in binary mode once lost on the
// installer's re-run. The re-run keeps every line an operator added to gateway.env and broker.env (not only the web
// session timeouts), keeps the installed origin when --origin is not given (it reset it to https://localhost:8443),
// and refuses another --origin before writing files. A release directory without another platform's CLI build
// (an operator who copied only this host's) installs with a warning instead of stopping. Without root and without a database, so init fails;
// everything checked here is written before it runs.
func TestInstallerRerunKeepsSettings(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	other := "linux arm64"
	if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" {
		other = "linux amd64"
	}
	otherDir := strings.ReplaceAll(other, " ", "_")
	r := newRelease(t)
	// The manifest lists another platform's CLI that the release directory lacks.
	r.extra = []string{"file kelso " + other + " " + strings.Repeat("ab", 32) + " " + otherDir + "/kelso"}
	r.sign(t, r.manifest(t, nil))
	home := t.TempDir()
	dir := filepath.Join(home, "kelso")
	env := append(installEnv(t, home, r, nil), "XDG_CONFIG_HOME="+filepath.Join(home, "config"))
	args := []string{"--mode", "binary", "--systemd", "none", "--prefix", filepath.Join(home, "bin"), "--dir", dir,
		"--answers-from-stdin"}
	addr := freeAddr(t)
	origin := "https://" + addr
	out, _ := runInstaller(t, env, "", append(args, "--origin", origin)...) // init fails: no database
	if !strings.Contains(out, "the release has no kelso CLI for "+strings.ReplaceAll(other, " ", "/")) {
		t.Fatalf("no warning for the missing CLI build:\n%s", out)
	}
	if strings.Contains(out, "cannot read file://") {
		t.Fatalf("the missing CLI build stopped the install:\n%s", out)
	}
	own := filepath.Join(dir, "downloads", runtime.GOOS+"_"+runtime.GOARCH, "kelso")
	if _, err := os.Stat(own); err != nil {
		t.Fatalf("this platform's CLI download: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "downloads", otherDir)); !os.IsNotExist(err) {
		t.Fatalf("a directory for the missing platform's CLI: %v", err)
	}

	// The operator's own settings, a comment, and a database URL from an installer before KELSO_DATABASE_URL_FILE
	// (the gateway refuses both, so the re-run drops it).
	gwEnv, brEnv := filepath.Join(dir, "etc", "gateway", "gateway.env"), filepath.Join(dir, "etc", "broker", "broker.env")
	// Lines that set an installer-owned key however a reader spells it (systemd and hostenv skip blanks, sh and
	// hostenv take "export ") are dropped too: kept, they would override the installer's settings.
	added := "# tuned by hand\nKELSO_ADMIN_SESSION_MAX='4h'\nKELSO_WEB_SESSION_IDLE='30m'\nKELSO_DATABASE_URL='postgres://old@db/kelso'\n" +
		"  KELSO_DATABASE_URL_FILE=/tmp/evil\nexport KELSO_TLS_KEY=/tmp/evil\nKELSO_ORIGIN = https://evil.example\n"
	appendFile := func(p, s string) {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	// Lines the installer must never run (it often runs as root): a command substitution, and an unquoted value with
	// a blank, which sourcing would run as the command "b".
	marker := filepath.Join(home, "sourced")
	payload := "KELSO_X=a b\nKELSO_Y=$(touch " + marker + ")\n"
	appendFile(gwEnv, added+payload)
	appendFile(brEnv, "KELSO_BROKER_LOG_LEVEL=debug\n"+payload)

	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, rerun := range []int{1, 2} { // twice: nothing is duplicated
		out, _ = runInstaller(t, env, "", args...)
		if !strings.Contains(out, "Keeping the installed origin "+origin) {
			t.Fatalf("re-run %d didn't keep the origin:\n%s", rerun, out)
		}
		gw, br := read(gwEnv), read(brEnv)
		for _, want := range []string{"KELSO_ORIGIN='" + origin + "'\n", "KELSO_LISTEN='" + addr + "'\n",
			"# tuned by hand\nKELSO_ADMIN_SESSION_MAX='4h'\nKELSO_WEB_SESSION_IDLE='30m'\n"} {
			if strings.Count(gw, want) != 1 {
				t.Errorf("re-run %d: gateway.env doesn't have %q once:\n%s", rerun, want, gw)
			}
		}
		if strings.Contains(gw, "KELSO_DATABASE_URL=") || strings.Contains(gw, "postgres://") || strings.Contains(gw, "evil") {
			t.Errorf("re-run %d kept a database URL in gateway.env:\n%s", rerun, gw)
		}
		if strings.Count(br, "KELSO_BROKER_LOG_LEVEL=debug\n") != 1 || !strings.HasSuffix(br, "KELSO_BROKER_HOME='"+filepath.Join(dir, "broker")+"'\n") {
			t.Errorf("re-run %d: broker.env:\n%s", rerun, br)
		}
		if fi, err := os.Stat(gwEnv); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("re-run %d: gateway.env: %v, want mode 640", rerun, err)
		}
		if strings.Count(gw, payload) != 1 || strings.Count(br, payload) != 1 {
			t.Errorf("re-run %d: the operator's lines aren't kept as written:\n%s\n%s", rerun, gw, br)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("re-run %d ran a line of the env files (it sourced them): %v\n%s", rerun, err, out)
		}
		if strings.Contains(out, "b: not found") || strings.Contains(out, "command not found") {
			t.Fatalf("re-run %d ran KELSO_X=a b:\n%s", rerun, out)
		}
		if !strings.Contains(out, "kelso-gateway init failed") {
			t.Fatalf("re-run %d didn't reach init:\n%s", rerun, out)
		}
	}

	// An invalid --origin is refused before any warning about moving the installed one.
	out, err := runInstaller(t, env, "", append(args, "--origin", "https://bad host")...)
	if err == nil || strings.Contains(out, "changing the origin") || !strings.Contains(out, "--origin is https://host[:port]") {
		t.Fatalf("an invalid --origin on a re-run: %v\n%s", err, out)
	}

	// Another origin is refused before rewriting the installed files.
	const moved = "https://127.0.0.2:9443"
	writeFile(t, filepath.Join(dir, "installed"), []byte("tls self-signed\n"))
	before, state := read(gwEnv), read(filepath.Join(dir, "installed"))
	out, err = runInstaller(t, env, "", append(args, "--origin", moved)...)
	if err == nil || !strings.Contains(out, "--origin cannot change it") || read(gwEnv) != before || read(filepath.Join(dir, "installed")) != state {
		t.Fatalf("--origin on a re-run: %v\n%s", err, out)
	}
}

// TestInstallerRefusesShortDNSNames: --origin must not leave an installation the gateway cannot initialise.
func TestInstallerRefusesShortDNSNames(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kelso")
	out, err := runInstaller(t, os.Environ(), "", "--mode", "compose", "--dir", dir, "--origin", "https://kelso")
	if err == nil || !strings.Contains(out, "full DNS name") {
		t.Fatalf("short name: %v\n%s", err, out)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("short name wrote the install directory: %v", err)
	}
}

// TestInstallerEquivalentOrigin: an upgrade accepts the same origin in another spelling and keeps the stored one.
func TestInstallerEquivalentOrigin(t *testing.T) {
	fns := installerFunc(t, "die", "matches", "installed_origin", "choose_origin", "split_origin", "origin_changed", "start_over")
	for _, mode := range []string{"binary", "compose"} {
		for _, tc := range []struct {
			stored, requested string
			refused           bool
		}{
			{"https://kelso.example.org", "https://KELSO.example.org:443/", false},
			{"https://KELSO.example.org:443", "https://kelso.example.org", false},
			{"HTTPS://KELSO.example.org:443/", "https://kelso.example.org", false},
			{"https://kelso.example.org", "HTTPS://kelso.example.org/", false},
			{"https://kelso.example.org:443", "https://kelso.example.org:8443", true},
			{"https://kelso.example.org", "https://other.example.org", true},
		} {
			t.Run(mode+"/"+tc.stored+"/"+tc.requested, func(t *testing.T) {
				dir := t.TempDir()
				path, content := filepath.Join(dir, ".env"), "KELSO_ORIGIN="+tc.stored+"\n"
				if mode == "binary" {
					path = filepath.Join(dir, "etc", "gateway", "gateway.env")
					content = "KELSO_ORIGIN='" + tc.stored + "'\n"
				}
				writeFile(t, path, []byte(content))
				cmd := exec.Command("sh", "-c", fns+`MODE=$1 DIR=$2 ORIGIN=$3; choose_origin; split_origin || die "$ORIGIN_PROBLEM"; origin_changed; printf '%s\n' "$ORIGIN"`, "sh", mode, dir, tc.requested) //nolint:gosec // G204: the installer's own functions
				out, err := cmd.CombinedOutput()
				if tc.refused {
					if err == nil || !bytes.Contains(out, []byte("--origin cannot change it")) {
						t.Fatalf("different origin: %v %s", err, out)
					}
				} else if err != nil || string(out) != tc.stored+"\n" {
					t.Fatalf("same origin: %v %s", err, out)
				}
				if after, err := os.ReadFile(path); err != nil || string(after) != content {
					t.Fatalf("stored address changed: %v", err)
				}
			})
		}
	}
}

// TestInstallerFetchOptional: a CLI build the release lacks (a missing local file, an answer 404) is skipped; any
// other failure to fetch it (a file that can't be read, a server error, a refused connection) stops the install.
func TestInstallerFetchOptional(t *testing.T) {
	// The installer downloads with curl; a host without it can't run the installer, so that is a failure, not a skip.
	if _, err := exec.LookPath("curl"); err != nil {
		t.Fatalf("the installer needs curl: %v", err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "build")
		case "/missing":
			http.NotFound(w, r)
		default:
			http.Error(w, "broken", http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	writeFile(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	writeFile(t, filepath.Join(dir, "there"), []byte("build"))
	if err := os.Mkdir(filepath.Join(dir, "unreadable"), 0o700); err != nil { // a directory: cp can't copy it
		t.Fatal(err)
	}
	fns := installerFunc(t, "die", "fetch_optional")
	run := func(url string) (string, int) {
		out := filepath.Join(t.TempDir(), "out")
		cmd := exec.Command("sh", "-c", fns+`fetch_optional "$1" "$2"; rc=$?; [ $rc != 0 ] || cat "$2"; echo " rc=$rc"`, "sh", url, out) //nolint:gosec // G204: the installer's own functions
		cmd.Env = append(os.Environ(), "CURL_CA_BUNDLE="+ca)
		b, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(b), code
	}
	for _, c := range []struct {
		url, want string
		exit      int
	}{
		{"file://" + filepath.Join(dir, "there"), "build rc=0", 0},
		{"file://" + filepath.Join(dir, "absent"), " rc=1", 0},
		{"file://" + filepath.Join(dir, "unreadable"), "cannot read file://", 1},
		{srv.URL + "/ok", "build rc=0", 0},
		{srv.URL + "/missing", " rc=1", 0},
		{srv.URL + "/broken", "(HTTP 500)", 1},
		{"https://127.0.0.1:1/refused", "cannot download", 1},
	} {
		out, code := run(c.url)
		if code != c.exit || !strings.Contains(out, c.want) {
			t.Errorf("fetch_optional %s: exit %d, %q; want exit %d with %q", c.url, code, out, c.exit, c.want)
		}
	}
}

// TestInstallerCLIDownloadLicences: a licence or notice file the release lacks is skipped with a warning; one that
// doesn't match the manifest, or whose manifest line is invalid, stops the install before the downloads are replaced.
func TestInstallerCLIDownloadLicences(t *testing.T) {
	fns := installerFunc(t, "die", "warn", "matches", "fetch_optional", "sha256", "cli_downloads")
	const notice = "the notice"
	hash := sha256.Sum256([]byte(notice))
	sum := hex.EncodeToString(hash[:])
	for _, c := range []struct {
		name, line string // line: NOTICE's manifest line
		content    string // NOTICE's content in the release; "" for no file
		want       string // in the output
		exit       int
		installed  bool // NOTICE is among the downloads
	}{
		{"matches", "file NOTICE any any " + sum + " licenses/NOTICE", notice, "", 0, true},
		{"changed", "file NOTICE any any " + sum + " licenses/NOTICE", "another notice", "NOTICE does not match the manifest's SHA-256", 1, false},
		{"file missing", "file NOTICE any any " + sum + " licenses/NOTICE", "", "the release has no NOTICE", 0, false},
		{"line missing", "", notice, "the release has no NOTICE", 0, false},
		{"path climbs out", "file NOTICE any any " + sum + " licenses/../licenses/NOTICE", notice, "invalid path for NOTICE", 1, false},
		{"checksum malformed", "file NOTICE any any " + sum[:63] + " licenses/NOTICE", notice, "checksum of NOTICE is malformed", 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "downloads")
			writeFile(t, filepath.Join(out, "VERSION"), []byte("old\n"))
			writeFile(t, filepath.Join(dir, "kelso-release.txt"), []byte(c.line+"\n"))
			if c.content != "" {
				writeFile(t, filepath.Join(dir, "licenses", "NOTICE"), []byte(c.content))
			}
			cmd := exec.Command("sh", "-c", "set -eu\n"+fns+`cli_downloads "$1"`, "sh", out) //nolint:gosec // G204: the installer's own functions
			cmd.Env = append(os.Environ(), "TMP="+dir, "MANIFEST=kelso-release.txt", "RELEASE_URL=file://"+dir, "VERSION=new")
			b, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != c.exit || !strings.Contains(string(b), c.want) {
				t.Fatalf("exit %d, want %d with %q:\n%s", code, c.exit, c.want, b)
			}
			version := "new\n"
			if c.exit != 0 {
				version = "old\n"
			}
			if v, err := os.ReadFile(filepath.Join(out, "VERSION")); err != nil || string(v) != version {
				t.Errorf("the downloads are version %q (%v), want %q", v, err, version)
			}
			got, err := os.ReadFile(filepath.Join(out, "licenses", "NOTICE"))
			if c.installed && (err != nil || string(got) != notice) {
				t.Errorf("the downloads' NOTICE: %q, %v", got, err)
			}
			if !c.installed && !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the downloads have a NOTICE: %q, %v", got, err)
			}
		})
	}
}
