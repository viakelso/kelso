package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// signRepo is a throwaway clone layout for scripts/release/sign-ssh.sh: the script and a tag_signers file committed on
// a main branch (refs/remotes/origin/main, as fetched), a commit off it, and the tag signing keys.
type signRepo struct {
	dir, listed, unlisted string
	main, side            string // commits
	env                   []string
}

func newSignRepo(t *testing.T) *signRepo {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		// No skip: these tests guard the release signature checks, and every host that runs them (CI's runners, a
		// maintainer's machine) has OpenSSH, as signing a release needs.
		t.Fatalf("the release signing tests need ssh-keygen (OpenSSH): %v", err)
	}
	base := t.TempDir()
	r := &signRepo{dir: filepath.Join(base, "repo")}
	// Only this test's configuration: no global or system git config (a maintainer's keyring or signing settings).
	r.env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t",
		"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org", "KELSO_RELEASE_MAIN=",
		"KELSO_TAG_SIGNERS=")
	key := func(name string) string {
		p := filepath.Join(base, name)
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", p).CombinedOutput(); err != nil { //nolint:gosec // G204: ssh-keygen on a key path in this test's temporary directory
			t.Fatalf("ssh-keygen: %v\n%s", err, out)
		}
		return p
	}
	r.listed, r.unlisted = key("listed"), key("unlisted")
	pub, err := os.ReadFile(r.listed + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	script, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "release", "sign-ssh.sh"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(r.dir, "scripts", "release", "sign-ssh.sh"), script)
	if err := os.Chmod(filepath.Join(r.dir, "scripts", "release", "sign-ssh.sh"), 0o700); err != nil { //nolint:gosec // G302: a test script
		t.Fatal(err)
	}
	buildTag, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "release", "build-tag.sh"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(r.dir, "scripts", "release", "build-tag.sh"), buildTag)
	if err := os.Chmod(filepath.Join(r.dir, "scripts", "release", "build-tag.sh"), 0o700); err != nil { //nolint:gosec // G302: a test script
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(r.dir, "scripts", "release", "tag_signers"),
		[]byte("# tag signers\nrelease@example.org namespaces=\"git\" "+fields[0]+" "+fields[1]+"\n"))
	r.git(t, "init", "-q", "-b", "work")
	r.git(t, "add", "-A")
	r.git(t, "commit", "-q", "-m", "main")
	r.main = r.git(t, "rev-parse", "HEAD")
	r.git(t, "update-ref", "refs/remotes/origin/main", r.main)
	r.git(t, "commit", "-q", "--allow-empty", "-m", "unreviewed")
	r.side = r.git(t, "rev-parse", "HEAD")
	r.git(t, "checkout", "-q", "--detach", r.main)
	return r
}

func (r *signRepo) git(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.dir}, args...)...) //nolint:gosec // G204: git on this test's throwaway repository, with the test's own arguments
	cmd.Env = r.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// tag makes a tag: signed with key (an SSH key file), annotated but unsigned (key ""), or lightweight (key "-").
func (r *signRepo) tag(t *testing.T, name, commit, key string) {
	t.Helper()
	switch key {
	case "-":
		r.git(t, "tag", name, commit)
	case "":
		r.git(t, "tag", "-a", "-m", "release", name, commit)
	default:
		r.git(t, "-c", "gpg.format=ssh", "-c", "user.signingkey="+key, "tag", "-s", "-m", "release", name, commit)
	}
}

// sign runs sign-ssh.sh on a release of version built from commit, with extra environment.
func (r *signRepo) sign(t *testing.T, version, commit string, env ...string) string {
	t.Helper()
	rel := t.TempDir()
	writeFile(t, filepath.Join(rel, "kelso-release.txt"),
		[]byte("kelso-release 1\nversion "+version+"\nsource git+https://github.com/viakelso/kelso "+commit+"\n"))
	writeFile(t, filepath.Join(rel, "kelso-release.txt.sigstore.json"), []byte("{}"))
	cmd := exec.Command(filepath.Join(r.dir, "scripts", "release", "sign-ssh.sh"), rel, r.unlisted) //nolint:gosec // G204: the script under test
	cmd.Env = append(append([]string{}, r.env...), env...)
	cmd.Env = append(cmd.Env, "PATH="+os.Getenv("PATH"))
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// TestSignSSHChecksTheTag: sign-ssh.sh signs only a tag signed by a key of the main branch's tag_signers, on a
// commit of refs/remotes/origin/main, run from a checkout of that main; a tag named origin/main doesn't stand in for
// the branch.
func TestSignSSHChecksTheTag(t *testing.T) {
	r := newSignRepo(t)
	const passed = "is signed by a listed tag signer and names"

	r.tag(t, "v1.0.0", r.main, r.listed)
	if out := r.sign(t, "v1.0.0", r.main); !strings.Contains(out, passed) || !strings.Contains(out, "which is on refs/remotes/origin/main") {
		t.Fatalf("a signed tag on main:\n%s", out)
	}

	// The reported bypass: a tag named origin/main pointing at the unreviewed commit. Short names resolve tags first;
	// the full ref doesn't.
	r.tag(t, "origin/main", r.side, "-")
	r.tag(t, "v1.0.1", r.side, r.listed)
	if out := r.sign(t, "v1.0.1", r.side); strings.Contains(out, passed) || !strings.Contains(out, "is not on refs/remotes/origin/main") {
		t.Fatalf("a tag named origin/main on an unreviewed commit:\n%s", out)
	}
	if out := r.sign(t, "v1.0.1", r.side, "KELSO_RELEASE_MAIN=origin/main"); strings.Contains(out, passed) ||
		!strings.Contains(out, "KELSO_RELEASE_MAIN is a full ref name") {
		t.Fatalf("a short KELSO_RELEASE_MAIN:\n%s", out)
	}
	if out := r.sign(t, "v1.0.0", r.main, "KELSO_RELEASE_MAIN=refs/remotes/origin/main"); !strings.Contains(out, passed) ||
		!strings.Contains(out, "WARNING: KELSO_RELEASE_MAIN") {
		t.Fatalf("KELSO_RELEASE_MAIN set: no warning:\n%s", out)
	}

	for _, tc := range []struct {
		name, key, want string
	}{
		{"a tag signed by a key tag_signers doesn't list", r.unlisted, "is not signed by a key of"},
		{"an unsigned annotated tag", "", "carries no SSH signature"},
		{"a lightweight tag", "-", "not an annotated, signed tag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := "v1.1.0-" + strings.ReplaceAll(strings.Fields(tc.name)[1], ",", "")
			r.tag(t, v, r.main, tc.key)
			if out := r.sign(t, v, r.main); strings.Contains(out, passed) || !strings.Contains(out, tc.want) {
				t.Fatalf("want a refusal with %q:\n%s", tc.want, out)
			}
		})
	}

	// A maintainer's signed tag of another release, put under this release's name: the tag object names v1.0.0, so
	// it can't vouch for v1.0.2 (CI would build the old commit as v1.0.2 and defeat the downgrade checks).
	r.git(t, "update-ref", "refs/tags/v1.0.2", r.git(t, "rev-parse", "refs/tags/v1.0.0"))
	if out := r.sign(t, "v1.0.2", r.main); strings.Contains(out, passed) || !strings.Contains(out, "is not tag v1.0.2 of commit") {
		t.Fatalf("a signed tag of another release under this release's name:\n%s", out)
	}
	// CI's build-tag.sh refuses it too (and gets past the check for the tag itself, to fail later without build.sh).
	buildTag := func(tag string) string {
		cmd := exec.Command(filepath.Join(r.dir, "scripts", "release", "build-tag.sh"), tag, t.TempDir()) //nolint:gosec // G204: the script under test
		cmd.Env = r.env
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := buildTag("v1.0.2"); !strings.Contains(out, "holds the tag object of v1.0.0, not of v1.0.2") {
		t.Fatalf("build-tag.sh with another release's tag object:\n%s", out)
	}
	if out := buildTag("v1.0.0"); strings.Contains(out, "holds the tag object") || !strings.Contains(out, "scripts/release/build.sh: No such file") {
		t.Fatalf("build-tag.sh with the release's own tag:\n%s", out)
	}
	// A lightweight tag is no release tag, and without an origin to fetch the tag object from it stays one.
	if out := buildTag("v1.1.0-lightweight"); !strings.Contains(out, "is not an annotated tag") {
		t.Fatalf("build-tag.sh with a lightweight tag:\n%s", out)
	}
	// CI: actions/checkout with fetch-depth 1 writes the tag as a lightweight ref to the commit. build-tag.sh fetches
	// the tag object from origin and checks it, so another release's tag object is still refused there.
	for tag, want := range map[string]string{
		"v1.0.0": "scripts/release/build.sh: No such file",
		"v1.0.2": "holds the tag object of v1.0.0, not of v1.0.2",
	} {
		ci := filepath.Join(t.TempDir(), "ci")
		clone := exec.Command("git", "clone", "-q", "--depth=1", "--no-tags", "--branch", tag, "file://"+r.dir, ci) //nolint:gosec // G204: test paths
		clone.Env = r.env
		if out, err := clone.CombinedOutput(); err != nil {
			t.Fatalf("git clone: %v\n%s", err, out)
		}
		lw := exec.Command("git", "-C", ci, "update-ref", "refs/tags/"+tag, "HEAD") //nolint:gosec // G204: test paths
		lw.Env = r.env
		if out, err := lw.CombinedOutput(); err != nil {
			t.Fatalf("git update-ref: %v\n%s", err, out)
		}
		cmd := exec.Command(filepath.Join(ci, "scripts", "release", "build-tag.sh"), tag, t.TempDir()) //nolint:gosec // G204: the script under test
		cmd.Env = r.env
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), want) {
			t.Fatalf("build-tag.sh on a shallow checkout of %s: want %q:\n%s", tag, want, out)
		}
	}

	// An SSH signature block followed by a PGP one: git verifies the last block, with GPG and whatever keyring this
	// machine has, so the tag is refused before that.
	body := strings.Replace(r.git(t, "cat-file", "tag", "v1.0.0"), "\ntag v1.0.0\n", "\ntag v1.2.0\n", 1) +
		"\n-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCAAdFiEE\n-----END PGP SIGNATURE-----\n"
	mktag := exec.Command("git", "-C", r.dir, "mktag") //nolint:gosec // G204: git mktag in this test's throwaway repository
	mktag.Env, mktag.Stdin = r.env, strings.NewReader(body)
	obj, err := mktag.Output()
	if err != nil {
		t.Fatalf("git mktag: %v", err)
	}
	r.git(t, "update-ref", "refs/tags/v1.2.0", strings.TrimSpace(string(obj)))
	if out := r.sign(t, "v1.2.0", r.main); strings.Contains(out, passed) || !strings.Contains(out, "carries no SSH signature") {
		t.Fatalf("a tag whose last signature is PGP:\n%s", out)
	}

	// Run from the tagged commit instead of main: refused, since that commit's own script would be the one running.
	r.git(t, "checkout", "-q", "--detach", r.side)
	if out := r.sign(t, "v1.0.0", r.main); strings.Contains(out, passed) || !strings.Contains(out, "this checkout is not refs/remotes/origin/main") {
		t.Fatalf("run from another checkout than main:\n%s", out)
	}
}
