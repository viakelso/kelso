package sigstore

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/releaseverify"
)

// TestRelease describes a small release tree in the release build's layout (scripts/release/build.md), unsigned.
type TestRelease struct {
	Version string
	Commit  string
	// Files are the binaries, platform path (linux_amd64/kelso) -> content. Default: one tiny kelso.
	Files map[string][]byte
	// SourceURI and Builder go into the manifest's header (defaults: kelso's repository, a local builder).
	SourceURI, Builder string
}

// Write lays the release out in dir: binaries, a compose file, an archive, an OCI image layout, an SPDX and a
// CycloneDX SBOM per binary, archive and image, the build's provenance statement and the manifest. The contents are
// stand-ins; only their digests and shapes matter to the verifier.
func (r TestRelease) Write(dir string) error {
	if r.Files == nil {
		r.Files = map[string][]byte{"linux_amd64/kelso": []byte("#!/bin/sh\necho kelso\n")}
	}
	if r.SourceURI == "" {
		r.SourceURI = "git+" + releaseverify.DefaultRepository
	}
	if r.Builder == "" {
		r.Builder = "urn:kelso:release-builder:local"
	}
	var lines []string
	write := func(rel string, data []byte) (string, error) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return "", err
		}
		if err := os.WriteFile(p, data, 0o644); err != nil { //nolint:gosec // G306: a test release
			return "", err
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	}
	sbom := func(subject string) error {
		base := "sbom/" + strings.NewReplacer("/", "_", ":", "_").Replace(subject)
		for _, f := range []struct{ format, ext, body string }{
			{"spdx", ".spdx.json", `{"spdxVersion":"SPDX-2.3","name":"` + subject + `"}`},
			{"cyclonedx", ".cdx.json", `{"bomFormat":"CycloneDX","specVersion":"1.6"}`},
		} {
			sha, err := write(base+f.ext, []byte(f.body))
			if err != nil {
				return err
			}
			lines = append(lines, fmt.Sprintf("sbom %s %s %s %s", f.format, subject, sha, base+f.ext))
		}
		return nil
	}
	for _, rel := range slices.Sorted(maps.Keys(r.Files)) {
		sha, err := write(rel, r.Files[rel])
		if err != nil {
			return err
		}
		plat, name, _ := strings.Cut(rel, "/")
		osName, arch, _ := strings.Cut(plat, "_")
		lines = append(lines, fmt.Sprintf("file %s %s %s %s %s", strings.TrimSuffix(name, ".exe"), osName, arch, sha, rel))
		if err := sbom(rel); err != nil {
			return err
		}
	}
	sha, err := write("compose/compose.yaml", []byte("services: {}\n"))
	if err != nil {
		return err
	}
	lines = append(lines, "file compose.yaml any any "+sha+" compose/compose.yaml")
	archive := "archives/kelso_" + r.Version + "_linux_amd64.tar.gz"
	if sha, err = write(archive, []byte("an archive")); err != nil {
		return err
	}
	lines = append(lines, "archive kelso linux amd64 "+sha+" "+archive)
	if err := sbom(archive); err != nil {
		return err
	}
	layout, indexDigest, err := ociLayout()
	if err != nil {
		return err
	}
	if sha, err = write("images/kelso-gateway.oci.tar", layout); err != nil {
		return err
	}
	lines = append(lines, "image kelso-gateway ghcr.io/viakelso/kelso-gateway@sha256:"+indexDigest,
		"oci kelso-gateway "+sha+" images/kelso-gateway.oci.tar")
	if err := sbom("image:kelso-gateway"); err != nil {
		return err
	}

	header := fmt.Sprintf("kelso-release 1\nversion %s\nsource %s %s\nepoch 1700000000\nbuilder %s\n", r.Version, r.SourceURI, r.Commit, r.Builder)
	partial, err := releaseverify.ParseManifest([]byte(header + strings.Join(lines, "\n") + "\n"))
	if err != nil {
		return err
	}
	st, err := BuildStatement(partial)
	if err != nil {
		return err
	}
	if sha, err = write("provenance/kelso-release.intoto.json", st); err != nil {
		return err
	}
	lines = append(lines, "provenance "+sha+" provenance/kelso-release.intoto.json")
	_, err = write(releaseverify.ManifestName, []byte(header+strings.Join(lines, "\n")+"\n"))
	return err
}

// BuildStatement is the build's unsigned provenance statement for a manifest (scripts/release/buildtool): every
// artefact as a subject, the version and source, the builder.
func BuildStatement(m *releaseverify.Manifest) ([]byte, error) {
	subjects := releaseverify.Subjects(m)
	var subj []any
	for _, n := range slices.Sorted(maps.Keys(subjects)) {
		subj = append(subj, map[string]any{"name": n, "digest": map[string]string{"sha256": subjects[n]}})
	}
	return json.MarshalIndent(map[string]any{
		"_type": "https://in-toto.io/Statement/v1", "subject": subj, "predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{"buildType": "https://viakelso.com/kelso/release-build/v1",
				"externalParameters": map[string]any{"version": m.Version,
					"source": map[string]any{"uri": m.SourceURI, "digest": map[string]string{"gitCommit": m.Commit}}}},
			"runDetails": map[string]any{"builder": map[string]string{"id": m.Builder}},
		},
	}, "", "  ")
}

// ociLayout is an OCI image layout tar holding one (empty) image index, and that index's digest.
func ociLayout() ([]byte, string, error) {
	index := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	sum := sha256.Sum256(index)
	d := hex.EncodeToString(sum[:])
	top := fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:%s","size":%d}]}`, d, len(index))
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range []struct {
		name string
		data []byte
	}{{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)}, {"index.json", []byte(top)}, {"blobs/sha256/" + d, index}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Typeflag: tar.TypeReg}); err != nil {
			return nil, "", err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), d, nil
}
