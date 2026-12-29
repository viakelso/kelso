package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/sigstore"
	"viakelso.com/kelso/pkg/releaseverify"
)

const verifyCommit = "89abcdef0123456789abcdef0123456789abcdef"

// signedRelease is a test release signed by a stand-in Sigstore and a throwaway maintainer key, with the trust
// files that verify it.
type signedRelease struct {
	dir, root, signers string
	standIn            *sigstore.StandIn
	key                *sigstore.MaintainerKey
}

func newSignedRelease(t *testing.T, o sigstore.ReleaseOptions) *signedRelease {
	t.Helper()
	s, err := sigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	k, err := sigstore.NewMaintainerKey()
	if err != nil {
		t.Fatal(err)
	}
	trust := t.TempDir()
	r := &signedRelease{dir: t.TempDir(), root: filepath.Join(trust, "trusted_root.json"),
		signers: filepath.Join(trust, "allowed_signers"), standIn: s, key: k}
	if err := (sigstore.TestRelease{Version: "v1.2.3", Commit: verifyCommit}).Write(r.dir); err != nil {
		t.Fatal(err)
	}
	if err := s.SignRelease(r.dir, o); err != nil {
		t.Fatal(err)
	}
	if err := k.SignManifest(r.dir); err != nil {
		t.Fatal(err)
	}
	root, err := s.TrustedRoot()
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, r.root, root)
	now := time.Now()
	writeTestFile(t, r.signers, []byte(k.AllowedSigner("release@example.org", now.AddDate(0, 0, -1), now.AddDate(0, 0, 1))+"\n"))
	return r
}

func writeTestFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.WriteFile(p, data, 0o600); err != nil { //nolint:gosec // G703: a path under the test's temp dirs
		t.Fatal(err)
	}
}

func (r *signedRelease) verify(h *harness, extra ...string) result {
	return h.run(append([]string{"verify", r.dir, "--trusted-root", r.root, "--allowed-signers", r.signers, "--json"}, extra...)...)
}

func TestVerifyAcceptsASignedRelease(t *testing.T) {
	h := newHarness(t)
	r := newSignedRelease(t, sigstore.ReleaseOptions{})
	res := r.verify(h)
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s\n%s", res.code, res.out, res.err)
	}
	m := res.json(t)
	if m["verified"] != true || m["version"] != "v1.2.3" || m["commit"] != verifyCommit {
		t.Fatalf("result %v", m)
	}
	sig := m["sigstore"].(map[string]any)
	if sig["identity"] != "https://github.com/viakelso/kelso/.github/workflows/release.yml@refs/tags/v1.2.3" {
		t.Errorf("identity %v", sig["identity"])
	}
	if m["provenance_identity"] != "https://github.com/viakelso/kelso/.github/workflows/release-build.yml@refs/tags/v1.2.3" {
		t.Errorf("provenance identity %v", m["provenance_identity"])
	}
	if fp := m["maintainer"].(map[string]any)["fingerprint"]; fp != r.key.Fingerprint() {
		t.Errorf("maintainer key %v, want %s", fp, r.key.Fingerprint())
	}
	if res := r.verify(h, "--signer-fingerprint", r.key.Fingerprint()); res.code != 0 {
		t.Fatalf("pinned to the signing key: exit %d\n%s", res.code, res.err)
	}
}

// TestVerifyRefusals: what `kelso verify` refuses.
func TestVerifyRefusals(t *testing.T) {
	h := newHarness(t)
	other, err := sigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	otherWorkflow := sigstore.GitHubWorkflow(releaseverify.DefaultRepository, ".github/workflows/other.yml", "v1.2.3", verifyCommit)
	tests := []struct {
		name   string
		opts   sigstore.ReleaseOptions
		tamper func(t *testing.T, r *signedRelease)
		args   []string
		want   string
	}{
		{name: "a changed binary", want: "linux_amd64/kelso: sha256",
			tamper: func(t *testing.T, r *signedRelease) {
				writeTestFile(t, filepath.Join(r.dir, "linux_amd64", "kelso"), []byte("#!/bin/sh\necho owned\n"))
			}},
		{name: "a bundle from another identity", opts: sigstore.ReleaseOptions{ManifestIdentity: &otherWorkflow}, want: "not by"},
		{name: "provenance from another workflow", opts: sigstore.ReleaseOptions{ProvenanceIdentity: &otherWorkflow},
			want: "kelso-release.provenance.sigstore.json: bundle: signed by"},
		{name: "provenance for another digest", want: "subject linux_amd64/kelso has digest",
			tamper: func(t *testing.T, r *signedRelease) {
				data, err := os.ReadFile(filepath.Join(r.dir, releaseverify.ManifestName))
				if err != nil {
					t.Fatal(err)
				}
				m, err := releaseverify.ParseManifest(data)
				if err != nil {
					t.Fatal(err)
				}
				subjects := releaseverify.Subjects(m)
				subjects["linux_amd64/kelso"] = strings.Repeat("e", 64)
				st, err := sigstore.GitHubProvenance(subjects, releaseverify.DefaultRepository, releaseverify.DefaultReleaseWorkflow, "v1.2.3", verifyCommit)
				if err != nil {
					t.Fatal(err)
				}
				att, err := r.standIn.SignDSSE(sigstore.InTotoPayloadType, st, sigstore.GitHubWorkflow(releaseverify.DefaultRepository,
					releaseverify.DefaultBuildWorkflow, "v1.2.3", verifyCommit), sigstore.Options{})
				if err != nil {
					t.Fatal(err)
				}
				writeTestFile(t, filepath.Join(r.dir, releaseverify.AttestationName), att)
			}},
		{name: "no provenance attestation", want: "kelso-release.provenance.sigstore.json",
			tamper: func(t *testing.T, r *signedRelease) { remove(t, r.dir, releaseverify.AttestationName) }},
		{name: "a missing SBOM", want: "no cyclonedx SBOM for linux_amd64/kelso",
			tamper: func(t *testing.T, r *signedRelease) {
				p := filepath.Join(r.dir, releaseverify.ManifestName)
				data, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				var keep []string
				for _, l := range strings.SplitAfter(string(data), "\n") {
					if !strings.HasPrefix(l, "sbom cyclonedx linux_amd64/kelso ") {
						keep = append(keep, l)
					}
				}
				writeTestFile(t, p, []byte(strings.Join(keep, "")))
				if err := r.standIn.SignRelease(r.dir, sigstore.ReleaseOptions{}); err != nil {
					t.Fatal(err)
				}
				if err := r.key.SignManifest(r.dir); err != nil {
					t.Fatal(err)
				}
			}},
		// A line of a kind this verifier doesn't know, signed by both: it can't be checked, so nothing verifies.
		{name: "a signed line of an unknown kind", want: "a kind this verifier can't check: verifier kelso-verify",
			tamper: func(t *testing.T, r *signedRelease) {
				p := filepath.Join(r.dir, releaseverify.ManifestName)
				data, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				data = append(data, "verifier kelso-verify linux amd64 "+strings.Repeat("a", 64)+" linux_amd64/kelso-verify\n"...)
				writeTestFile(t, p, data)
				if err := r.standIn.SignRelease(r.dir, sigstore.ReleaseOptions{}); err != nil {
					t.Fatal(err)
				}
				if err := r.key.SignManifest(r.dir); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "only the Sigstore signature", want: "kelso-release.txt.sig",
			tamper: func(t *testing.T, r *signedRelease) { remove(t, r.dir, releaseverify.SSHSignatureName) }},
		{name: "only the SSH signature", want: "kelso-release.txt.sigstore.json",
			tamper: func(t *testing.T, r *signedRelease) { remove(t, r.dir, releaseverify.BundleName) }},
		{name: "a key whose window doesn't cover the timestamp", want: "was not valid",
			tamper: func(t *testing.T, r *signedRelease) {
				now := time.Now()
				writeTestFile(t, r.signers, []byte(r.key.AllowedSigner("release@example.org", now.AddDate(0, 0, -30), now.AddDate(0, 0, -1))))
			}},
		{name: "a key removed from allowed_signers", want: "not an allowed signer",
			tamper: func(t *testing.T, r *signedRelease) {
				k, err := sigstore.NewMaintainerKey()
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				writeTestFile(t, r.signers, []byte(k.AllowedSigner("next@example.org", now.AddDate(0, 0, -1), now.AddDate(0, 0, 1))))
			}},
		{name: "another pinned key", args: []string{"--signer-fingerprint", "SHA256:" + strings.Repeat("A", 43)}, want: "not the pinned"},
		{name: "a bundle without a timestamp", opts: sigstore.ReleaseOptions{Manifest: sigstore.Options{NoTimestamp: true}},
			want: "without a verified timestamp"},
		{name: "a timestamp from an authority outside the trusted root", opts: sigstore.ReleaseOptions{Manifest: sigstore.Options{TimestampBy: other}},
			want: "not signed by a timestamp authority of the trusted root"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newSignedRelease(t, tc.opts)
			if tc.tamper != nil {
				tc.tamper(t, r)
			}
			res := r.verify(h, tc.args...)
			if res.code != 1 || !strings.Contains(res.out+res.err, tc.want) {
				t.Fatalf("exit %d, want 1 with %q:\n%s\n%s", res.code, tc.want, res.out, res.err)
			}
		})
	}
}

// TestVerifyNeedsTrustAnchors: this build carries no Sigstore root or maintainer key yet, so they must be given.
func TestVerifyNeedsTrustAnchors(t *testing.T) {
	h := newHarness(t)
	r := newSignedRelease(t, sigstore.ReleaseOptions{})
	res := h.run("verify", r.dir, "--allowed-signers", r.signers)
	if res.code != 2 || !strings.Contains(res.err, "no Sigstore trusted root is built in") {
		t.Fatalf("exit %d:\n%s", res.code, res.err)
	}
	res = h.run("verify", r.dir, "--trusted-root", r.root)
	if res.code != 2 || !strings.Contains(res.err, "no maintainer key is built in") {
		t.Fatalf("exit %d:\n%s", res.code, res.err)
	}
}

func remove(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}
