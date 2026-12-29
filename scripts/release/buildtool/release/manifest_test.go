package release

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

const (
	hexA   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hexB   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	commit = "0123456789abcdef0123456789abcdef01234567"
)

func validManifest() string {
	return "kelso-release 1\n" +
		"version v0.2.0-a.1\n" +
		"source git+https://github.com/viakelso/kelso " + commit + "\n" +
		"epoch 1765000000\n" +
		"builder urn:kelso:release-builder:local\n" +
		"file kelso-gateway linux amd64 " + hexA + " linux_amd64/kelso-gateway\n" +
		"file compose.yaml any any " + hexB + " compose/compose.yaml\n" +
		"archive kelso_v0.2.0-a.1_linux_amd64.tar.gz linux amd64 " + hexA + " archives/kelso_v0.2.0-a.1_linux_amd64.tar.gz\n" +
		"image kelso-gateway ghcr.io/viakelso/kelso-gateway@sha256:" + hexA + "\n" +
		"oci kelso-gateway " + hexB + " images/kelso-gateway.oci.tar\n" +
		"sbom spdx linux_amd64/kelso-gateway " + hexA + " sbom/linux_amd64_kelso-gateway.spdx.json\n" +
		"sbom cyclonedx image:kelso-gateway " + hexA + " sbom/image_kelso-gateway.cdx.json\n" +
		"provenance " + hexB + " provenance/kelso-release.intoto.json\n"
}

func TestParseManifestValid(t *testing.T) {
	m, err := ParseManifest([]byte(validManifest()))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "v0.2.0-a.1" || m.Source.Commit != commit || m.Epoch != 1765000000 || len(m.Files) != 2 ||
		len(m.Archives) != 1 || len(m.Images) != 1 || len(m.OCI) != 1 || len(m.SBOMs) != 2 || len(m.Provenance) != 1 {
		t.Fatalf("parsed %+v", m)
	}
	if got := m.Images[0].Ref(); got != "ghcr.io/viakelso/kelso-gateway@sha256:"+hexA {
		t.Fatalf("image ref %q", got)
	}
	// Marshal is canonical: it sorts, and parsing it again gives the same manifest.
	again, err := ParseManifest(m.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.Digests(), m.Digests()) || !bytes.Equal(again.Marshal(), m.Marshal()) {
		t.Fatal("marshal round trip differs")
	}
}

func TestManifestMarshalIgnoresOrder(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(validManifest(), "\n"), "\n")
	// Reverse the artefact lines (everything after the header fields).
	rev := append([]string{}, lines[:5]...)
	for i := len(lines) - 1; i >= 5; i-- {
		rev = append(rev, lines[i])
	}
	a, err := ParseManifest([]byte(validManifest()))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseManifest([]byte(strings.Join(rev, "\n") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Marshal(), b.Marshal()) {
		t.Fatal("the canonical form depends on line order")
	}
}

func TestParseManifestKeepsUnknownKinds(t *testing.T) {
	m, err := ParseManifest([]byte(validManifest() + "verifier kelso-verify linux amd64 " + hexA + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Extra) != 1 || !strings.Contains(string(m.Marshal()), "verifier kelso-verify") {
		t.Fatalf("extra %q", m.Extra)
	}
}

func TestParseManifestRefuses(t *testing.T) {
	v := validManifest()
	repl := func(old, new string) string { return strings.Replace(v, old, new, 1) }
	cases := map[string]string{
		"empty":               "",
		"no newline at end":   strings.TrimSuffix(v, "\n"),
		"wrong header":        repl("kelso-release 1", "kelso-release 2"),
		"bad version":         repl("version v0.2.0-a.1", "version 0.2.0"),
		"version twice":       v + "version v0.2.1\n",
		"no version":          repl("version v0.2.0-a.1\n", ""),
		"no source":           repl("source git+https://github.com/viakelso/kelso "+commit+"\n", ""),
		"no epoch":            repl("epoch 1765000000\n", ""),
		"no builder":          repl("builder urn:kelso:release-builder:local\n", ""),
		"short commit":        repl(commit, "0123456"),
		"negative epoch":      repl("epoch 1765000000", "epoch -1"),
		"epoch with zero":     repl("epoch 1765000000", "epoch 01765000000"),
		"two spaces":          repl("file kelso-gateway linux", "file  kelso-gateway linux"),
		"trailing space":      repl("linux_amd64/kelso-gateway\n", "linux_amd64/kelso-gateway \n"),
		"uppercase hex":       repl("linux amd64 "+hexA, "linux amd64 "+strings.ToUpper(hexA)),
		"absolute path":       repl(" linux_amd64/kelso-gateway", " /linux_amd64/kelso-gateway"),
		"dotdot path":         repl(" linux_amd64/kelso-gateway", " linux_amd64/../kelso-gateway"),
		"dot path":            repl(" linux_amd64/kelso-gateway", " linux_amd64/./kelso-gateway"),
		"double slash":        repl(" linux_amd64/kelso-gateway", " linux_amd64//kelso-gateway"),
		"url path":            repl(" compose/compose.yaml", " https://x/compose.yaml"),
		"path twice":          v + "file other linux amd64 " + hexA + " linux_amd64/kelso-gateway\n",
		"image not pinned":    repl("kelso-gateway@sha256:"+hexA, "kelso-gateway:latest"),
		"image twice":         v + "image kelso-gateway ghcr.io/viakelso/kelso-gateway@sha256:" + hexB + "\n",
		"sbom format":         repl("sbom spdx", "sbom swid"),
		"file field count":    repl("file compose.yaml any any", "file compose.yaml any"),
		"unknown kind upper":  v + "Verifier x\n",
		"control character":   v + "note a\tb\n",
		"non-ascii":           v + "note caf\xc3\xa9\n",
		"provenance no path":  repl(" provenance/kelso-release.intoto.json", ""),
		"builder not uri":     repl("builder urn:kelso:release-builder:local", "builder local"),
		"name with slash":     repl("file kelso-gateway", "file a/b"),
		"image bad repo":      repl("ghcr.io/viakelso/kelso-gateway@", "GHCR.io/x@"),
		"oci field count":     repl("oci kelso-gateway "+hexB, "oci kelso-gateway"),
		"carriage return":     repl("epoch 1765000000\n", "epoch 1765000000\r\n"),
		"blank line":          v + "\n",
		"subject with spaces": repl("sbom spdx linux_amd64/kelso-gateway", "sbom spdx image:"),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if m, err := ParseManifest([]byte(in)); err == nil {
				t.Fatalf("accepted: %+v", m)
			}
		})
	}
	if _, err := ParseManifest(bytes.Repeat([]byte("x"), MaxManifestSize+1)); err == nil {
		t.Fatal("accepted an oversized manifest")
	}
}

func TestValidPath(t *testing.T) {
	for p, want := range map[string]bool{
		"a": true, "linux_amd64/kelso": true, "a/b.c-d_e": true,
		"": false, "/a": false, "a/": false, "a//b": false, "../a": false, "a/..": false, "./a": false, "a b": false,
		".hidden": false, "a/.b": true, "a:b": false, "a\\b": false,
	} {
		if got := ValidPath(p); got != want {
			t.Errorf("ValidPath(%q) = %v, want %v", p, got, want)
		}
	}
}

func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(validManifest()))
	f.Add([]byte("kelso-release 1\nversion v1.0.0\n"))
	f.Add([]byte("kelso-release 1\nx y\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseManifest(data)
		if err != nil {
			return
		}
		// A manifest that parses marshals to one that parses to the same digests and the same bytes.
		out := m.Marshal()
		again, err := ParseManifest(out)
		if err != nil {
			t.Fatalf("marshalled manifest doesn't parse: %v\n%s", err, out)
		}
		if !bytes.Equal(again.Marshal(), out) || !reflect.DeepEqual(again.Digests(), m.Digests()) {
			t.Fatal("round trip differs")
		}
	})
}
