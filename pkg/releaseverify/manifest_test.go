package releaseverify

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const header = "kelso-release 1\nversion v1.2.3\nsource git+https://github.com/viakelso/kelso 0123456789abcdef0123456789abcdef01234567\nepoch 1700000000\nbuilder urn:kelso:release-builder:local\n"

func TestParseManifest(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	m, err := ParseManifest([]byte(header +
		"file kelso linux amd64 " + sum + " linux_amd64/kelso\n" +
		"archive kelso linux amd64 " + sum + " archives/k.tar.gz\n" +
		"image kelso-gateway ghcr.io/viakelso/kelso-gateway@sha256:" + sum + "\n" +
		"oci kelso-gateway " + sum + " images/kelso-gateway.oci.tar\n" +
		"sbom spdx image:kelso-gateway " + sum + " sbom/image_kelso-gateway.spdx.json\n" +
		"provenance " + sum + " provenance/kelso-release.intoto.json\n" +
		"signature-of-the-future x y\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "v1.2.3" || m.Commit != "0123456789abcdef0123456789abcdef01234567" || len(m.Files) != 1 ||
		len(m.Archives) != 1 || len(m.Images) != 1 || m.Images[0].Digest != sum || len(m.OCI) != 1 || len(m.SBOMs) != 1 ||
		len(m.Provenance) != 1 || len(m.Unknown) != 1 {
		t.Fatalf("parsed %+v", m)
	}
	subjects := Subjects(m)
	if len(subjects) != 5 || subjects["ghcr.io/viakelso/kelso-gateway"] != sum {
		t.Fatalf("subjects %v", subjects)
	}
}

func TestParseManifestRefusals(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	for name, text := range map[string]string{
		"not a manifest":    "kelso-release 2\n",
		"no source":         "kelso-release 1\nversion v1.2.3\nbuilder b\n",
		"two versions":      header + "version v1.2.4\n",
		"bad version":       strings.Replace(header, "v1.2.3", "latest", 1),
		"short commit":      strings.Replace(header, "01234567\n", "\n", 1),
		"empty field":       header + "file kelso  amd64 " + sum + " p\n",
		"path climbs":       header + "file kelso linux amd64 " + sum + " a/../../etc/passwd\n",
		"absolute path":     header + "file kelso linux amd64 " + sum + " /etc/passwd\n",
		"short digest":      header + "file kelso linux amd64 " + sum[:63] + " p\n",
		"image by tag":      header + "image kelso-gateway ghcr.io/viakelso/kelso-gateway:latest\n",
		"unknown sbom type": header + "sbom swid p " + sum + " p\n",
	} {
		if _, err := ParseManifest([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidPath(t *testing.T) {
	for p, ok := range map[string]bool{"a/b.c": true, "linux_amd64/kelso": true, "a//b": false, "./a": false, "a/..": false,
		"": false, "-a": false, "a b": false, "https://x": false} {
		if ValidPath(p) != ok {
			t.Errorf("ValidPath(%q) = %v", p, !ok)
		}
	}
}

func TestWindow(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	w := Window{Start: start}
	if !w.Contains(start) || w.Contains(start.Add(-time.Second)) || !w.Contains(start.AddDate(100, 0, 0)) {
		t.Fatal("open window")
	}
	w.End = start.Add(time.Hour)
	if !w.Contains(w.End) || w.Contains(w.End.Add(time.Nanosecond)) {
		t.Fatal("closed window")
	}
}

// TestBuiltinAnchors: this build carries no trusted root and no maintainer key yet, and says so.
func TestBuiltinAnchors(t *testing.T) {
	if _, err := LoadPolicy(Sources{}, false); !errors.Is(err, ErrNoTrustedRoot) {
		t.Fatalf("no built-in trusted root: %v", err)
	}
	if _, err := BuiltinSigners(); !errors.Is(err, ErrNoSigners) {
		t.Fatalf("no built-in signers: %v", err)
	}
	if _, err := LoadPolicy(Sources{SignerPin: "SHA256:short"}, false); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("a malformed pin: %v", err)
	}
	p := DefaultPolicy()
	m := &Manifest{Version: "v1.2.3", Commit: strings.Repeat("a", 40)}
	if id := p.ManifestIdentity(m); id.SAN != "https://github.com/viakelso/kelso/.github/workflows/release.yml@refs/tags/v1.2.3" ||
		id.SourceRef != "refs/tags/v1.2.3" || id.SourceCommit != m.Commit {
		t.Fatalf("identity %+v", id)
	}
}

// FuzzParsers: no input makes a parser panic, and the bundle verifier refuses what it can't read.
func FuzzParsers(f *testing.F) {
	f.Add([]byte(header))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"certificate":{"rawBytes":"AA=="}}}`))
	f.Add([]byte("-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"))
	f.Add([]byte(`a namespaces="x",valid-after="20260101Z" ssh-ed25519 AAAA`))
	f.Add([]byte{0x30, 0x03, 0x06, 0x01, 0x00})
	root := &TrustedRoot{}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseManifest(data)
		_, _ = ParseSSHSignature(data)
		_, _ = ParseAllowedSigners(data)
		_, _ = ParseTrustedRoot(data)
		_, _ = VerifyTimestamp(data, []byte("sig"), root)
		if _, err := VerifyBlob(data, []byte("m"), root, Identity{SAN: "x", Issuer: "y"}, BundleOptions{}); err == nil {
			t.Fatal("a bundle verified against an empty trusted root")
		}
	})
}
