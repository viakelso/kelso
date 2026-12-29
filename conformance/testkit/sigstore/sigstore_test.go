package sigstore_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/sigstore"
	"viakelso.com/kelso/pkg/releaseverify"
)

const (
	repo   = "https://github.com/viakelso/kelso"
	commit = "0123456789abcdef0123456789abcdef01234567"
)

func standIn(t *testing.T) (*sigstore.StandIn, *releaseverify.TrustedRoot) {
	t.Helper()
	s, err := sigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	return s, root(t, s)
}

func root(t *testing.T, s *sigstore.StandIn) *releaseverify.TrustedRoot {
	t.Helper()
	data, err := s.TrustedRoot()
	if err != nil {
		t.Fatal(err)
	}
	r, err := releaseverify.ParseTrustedRoot(data)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func want(id sigstore.Identity) releaseverify.Identity {
	return releaseverify.Identity{SAN: id.SAN, Issuer: sigstore.GitHubIssuer, SourceRepository: id.SourceRepository,
		SourceCommit: id.SourceCommit, SourceRef: id.SourceRef}
}

// TestBlobBundleVerifies: a bundle the stand-in signs verifies with its trusted root, and the verified time is the
// timestamp authority's.
func TestBlobBundleVerifies(t *testing.T) {
	s, r := standIn(t)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	s.Now = sigstore.At(at)
	id := sigstore.GitHubWorkflow(repo, ".github/workflows/release.yml", "v1.2.3", commit)
	b, err := s.SignBlob([]byte("manifest"), id, sigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	v, err := releaseverify.VerifyBlob(b, []byte("manifest"), r, want(id), releaseverify.BundleOptions{RequireRFC3161: true})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Time.Equal(at) {
		t.Fatalf("verified time %s, want %s", v.Time, at)
	}
}

// TestBlobBundleRefusals: every way a bundle can fail to vouch for the artefact is refused.
func TestBlobBundleRefusals(t *testing.T) {
	s, r := standIn(t)
	other, otherRoot := standIn(t)
	id := sigstore.GitHubWorkflow(repo, ".github/workflows/release.yml", "v1.2.3", commit)
	sign := func(t *testing.T, o sigstore.Options) []byte {
		t.Helper()
		b, err := s.SignBlob([]byte("manifest"), id, o)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := sign(t, sigstore.Options{})
	edit := func(b []byte, f func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	entry := func(m map[string]any) map[string]any {
		return m["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
	}
	tests := []struct {
		name     string
		bundle   []byte
		artefact string
		id       releaseverify.Identity
		root     *releaseverify.TrustedRoot
		opts     releaseverify.BundleOptions
		want     string
	}{
		{name: "another artefact", bundle: good, artefact: "changed", want: "signs something else"},
		{name: "another workflow", bundle: good,
			id: want(sigstore.GitHubWorkflow(repo, ".github/workflows/other.yml", "v1.2.3", commit)), want: "not by"},
		{name: "another repository", bundle: good,
			id: want(sigstore.GitHubWorkflow("https://github.com/attacker/kelso", ".github/workflows/release.yml", "v1.2.3", commit)), want: "not by"},
		{name: "another commit", bundle: good,
			id: want(sigstore.GitHubWorkflow(repo, ".github/workflows/release.yml", "v1.2.3", strings.Repeat("f", 40))), want: "source commit"},
		{name: "another issuer", bundle: good, id: func() releaseverify.Identity {
			w := want(id)
			w.Issuer = "https://accounts.example"
			return w
		}(), want: "OIDC issuer"},
		{name: "another sigstore", bundle: good, root: otherRoot, want: "outside the trusted root"},
		{name: "no timestamp", bundle: sign(t, sigstore.Options{NoTimestamp: true}),
			opts: releaseverify.BundleOptions{RequireRFC3161: true}, want: "without a verified timestamp"},
		{name: "no timestamp and no promise", bundle: sign(t, sigstore.Options{NoTimestamp: true, NoInclusionPromise: true}),
			want: "no verified timestamp"},
		{name: "timestamp by an authority outside the trusted root", bundle: sign(t, sigstore.Options{TimestampBy: other}),
			want: "not signed by a timestamp authority of the trusted root"},
		{name: "changed body", bundle: edit(good, func(m map[string]any) {
			entry(m)["canonicalizedBody"] = base64.StdEncoding.EncodeToString([]byte(`{"apiVersion":"0.0.1","kind":"hashedrekord"}`))
		}), want: "another artefact digest"},
		{name: "proof of another index", bundle: edit(good, func(m map[string]any) {
			entry(m)["inclusionProof"].(map[string]any)["logIndex"] = "1"
		}), want: "not included"},
		{name: "forged signed entry timestamp", bundle: edit(good, func(m map[string]any) {
			entry(m)["integratedTime"] = "1"
		}), want: "signed entry timestamp does not verify"},
		{name: "unsigned checkpoint", bundle: edit(good, func(m map[string]any) {
			p := entry(m)["inclusionProof"].(map[string]any)["checkpoint"].(map[string]any)
			p["envelope"] = strings.SplitAfter(p["envelope"].(string), "\n\n")[0] + "— rekor.standin.test AAAAAAAA\n"
		}), want: "not signed by the log"},
		{name: "Rekor v2 entry", bundle: edit(good, func(m map[string]any) {
			entry(m)["kindVersion"] = map[string]string{"kind": "hashedrekord", "version": "0.0.2"}
		}), want: "Rekor v1"},
		{name: "old bundle version", bundle: edit(good, func(m map[string]any) {
			m["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.1"
		}), want: "media type"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.artefact == "" {
				tc.artefact = "manifest"
			}
			if tc.id.SAN == "" {
				tc.id = want(id)
			}
			if tc.root == nil {
				tc.root = r
			}
			_, err := releaseverify.VerifyBlob(tc.bundle, []byte(tc.artefact), tc.root, tc.id, tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// TestCertificateOutsideItsValidity: a timestamp after the short-lived certificate expired is refused.
func TestCertificateOutsideItsValidity(t *testing.T) {
	s, r := standIn(t)
	id := sigstore.GitHubWorkflow(repo, ".github/workflows/release.yml", "v1.2.3", commit)
	at := time.Now().UTC().Add(-2 * time.Hour)
	s.Now = sigstore.At(at)
	b, err := s.SignBlob([]byte("m"), id, sigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := releaseverify.VerifyBlob(b, []byte("m"), r, want(id), releaseverify.BundleOptions{}); err != nil {
		t.Fatal(err)
	}
	// The same certificate, timestamped an hour later by the (same) authority: the certificate had expired.
	s.Now = sigstore.At(at.Add(time.Hour))
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(m["messageSignature"].(map[string]any)["signature"].(string))
	tok, err := s.Timestamp(sig)
	if err != nil {
		t.Fatal(err)
	}
	m["verificationMaterial"].(map[string]any)["timestampVerificationData"] = map[string]any{"rfc3161Timestamps": []any{
		map[string]string{"signedTimestamp": base64.StdEncoding.EncodeToString(tok)}}}
	b2, _ := json.Marshal(m)
	_, err = releaseverify.VerifyBlob(b2, []byte("m"), r, want(id), releaseverify.BundleOptions{RequireRFC3161: true})
	if err == nil || !strings.Contains(err.Error(), "not valid at") {
		t.Fatalf("got %v, want a refusal of the expired certificate", err)
	}
}

// TestDSSEBundleVerifies: a provenance attestation the stand-in signs verifies, with its payload.
func TestDSSEBundleVerifies(t *testing.T) {
	s, r := standIn(t)
	id := sigstore.GitHubWorkflow(repo, ".github/workflows/release-build.yml", "v1.2.3", commit)
	st, err := sigstore.GitHubProvenance(map[string]string{"a": strings.Repeat("a", 64)}, repo, ".github/workflows/release.yml", "v1.2.3", commit)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.SignDSSE(sigstore.InTotoPayloadType, st, id, sigstore.Options{NoTimestamp: true})
	if err != nil {
		t.Fatal(err)
	}
	typ, payload, _, err := releaseverify.VerifyDSSE(b, r, want(id), releaseverify.BundleOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if typ != sigstore.InTotoPayloadType || string(payload) != string(st) {
		t.Fatalf("payload %q %q", typ, payload)
	}
	// A blob bundle isn't a DSSE bundle, nor the reverse.
	if _, _, _, err := releaseverify.VerifyDSSE(must(s.SignBlob(st, id, sigstore.Options{})), r, want(id), releaseverify.BundleOptions{}); err == nil {
		t.Fatal("a message signature passed as a DSSE envelope")
	}
	if _, err := releaseverify.VerifyBlob(b, st, r, want(id), releaseverify.BundleOptions{}); err == nil {
		t.Fatal("a DSSE envelope passed as a message signature")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
