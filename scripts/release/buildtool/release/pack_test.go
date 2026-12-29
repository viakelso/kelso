package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func testPackSpec(t *testing.T, out string) PackSpec {
	t.Helper()
	base, ref, _ := fakeBase(t)
	npm, err := NPMComponents([]byte(npmListing))
	if err != nil {
		t.Fatal(err)
	}
	return PackSpec{
		BinDir: helloBinaries(t), Out: out, Version: "v0.2.0-a.1",
		Source: Source{URI: "git+https://github.com/viakelso/kelso", Commit: commit}, Epoch: 1765000000,
		Builder: "urn:kelso:release-builder:local", Base: base, BaseRef: ref, ImageRepo: "ghcr.io/viakelso",
		Images: []string{"kelso-gateway"},
		Extra:  []ExtraFile{{Name: "compose.yaml", Path: "compose/compose.yaml", Data: []byte("services: {}\n")}},
		Legal: map[string][]byte{"LICENSE": []byte("Apache License 2.0\n"), "NOTICE": []byte("kelso\n"),
			"THIRD_PARTY_NOTICES.txt": []byte("notices\n")},
		NPM:       map[string][]Component{"kelso-gateway": npm},
		Toolchain: map[string]string{"go": "go1.27.4"},
	}
}

// packIn packs with the given umask and local time zone, as two release-dry builds differ.
func packIn(t *testing.T, out string, umask int, zone *time.Location) *Manifest {
	t.Helper()
	old := syscall.Umask(umask)
	oldLocal := time.Local
	time.Local = zone
	defer func() {
		syscall.Umask(old)
		time.Local = oldLocal
	}()
	m, err := Pack(testPackSpec(t, out))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPackIsReproducible(t *testing.T) {
	a, ma := goodRelease(t)
	b := filepath.Join(t.TempDir(), "elsewhere", "deeper", "release")
	packIn(t, b, 0o077, time.FixedZone("Chatham", 12*3600+45*60))

	c, err := Compare(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Differences) != 0 || len(c.Unlisted) != 0 {
		t.Fatalf("differences %q unlisted %q", c.Differences, c.Unlisted)
	}
	// Binaries (4) + compose + licences (3), archives (3 platforms), image, oci, SBOMs (2 × (4 + 3 + 1)), provenance.
	if want := 8 + 3 + 1 + 1 + 16 + 1; len(c.Equal) != want {
		t.Fatalf("%d digests compared, want %d: %q", len(c.Equal), want, c.Equal)
	}
	if len(ma.Images) != 1 || len(ma.Files) != 8 {
		t.Fatalf("manifest %+v", ma)
	}
	for _, f := range ma.Files {
		if f.Name == "kelso" && f.OS == "windows" && f.Path != "windows_amd64/kelso.exe" {
			t.Fatalf("windows path %q", f.Path)
		}
	}
	r, err := Check(a)
	if err != nil || len(r.Problems) != 0 {
		t.Fatalf("check: %v %q", err, r.Problems)
	}
}

var (
	goodOnce     sync.Once
	goodDir      string
	goodManifest *Manifest
)

// goodRelease packs one release tree for the tests that only read or copy it (packing takes seconds under -race).
func goodRelease(t *testing.T) (string, *Manifest) {
	t.Helper()
	goodOnce.Do(func() {
		dir, err := os.MkdirTemp("", "kelso-buildtool-good-")
		if err != nil {
			t.Fatal(err)
		}
		cleanupDirs = append(cleanupDirs, dir)
		goodDir = filepath.Join(dir, "release")
		goodManifest = packIn(t, goodDir, 0o022, time.UTC)
	})
	if goodManifest == nil {
		t.Fatal("packing the shared release failed")
	}
	return goodDir, goodManifest
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		data, err := os.ReadFile(p) //nolint:gosec // G122: the test's own temporary tree
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600) //nolint:gosec // G703: the test's own temporary tree
	})
	if err != nil {
		t.Fatal(err)
	}
}

func flipByte(t *testing.T, p string, at func(n int) int) {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	data[at(len(data))] ^= 0x01
	if err := os.WriteFile(p, data, 0o600); err != nil { //nolint:gosec // G703: the test's own temporary tree
		t.Fatal(err)
	}
}

// TestChangedByteIsReported: a byte changed in any artefact of a release tree is reported by Check and by Compare
// against a good build, whether or not the manifest was changed to match.
func TestChangedByteIsReported(t *testing.T) {
	good, m := goodRelease(t)
	var paths []string
	for _, f := range m.Files {
		paths = append(paths, f.Path)
	}
	for _, f := range m.Archives {
		paths = append(paths, f.Path)
	}
	for _, o := range m.OCI {
		paths = append(paths, o.Path)
	}
	seen := map[string]bool{}
	for _, s := range m.SBOMs {
		// One SBOM of each format and subject kind is enough.
		kind := s.Format + strings.SplitN(s.Subject, "/", 2)[0][:5]
		if !seen[kind] {
			seen[kind] = true
			paths = append(paths, s.Path)
		}
	}
	paths = append(paths, m.Provenance[0].Path, ManifestName, "SHA256SUMS")

	for _, p := range paths {
		for _, where := range []struct {
			name string
			at   func(int) int
		}{{"first", func(int) int { return 0 }}, {"middle", func(n int) int { return n / 2 }}, {"last", func(n int) int { return n - 2 }}} {
			t.Run(p+"/"+where.name, func(t *testing.T) {
				bad := filepath.Join(t.TempDir(), "bad")
				copyTree(t, good, bad)
				flipByte(t, filepath.Join(bad, filepath.FromSlash(p)), where.at)
				c, err := Compare(good, bad)
				if err != nil {
					// Only a changed manifest can fail to parse.
					if p != ManifestName {
						t.Fatal(err)
					}
					return
				}
				if len(c.Differences) == 0 {
					t.Fatalf("a changed byte in %s went unreported", p)
				}
			})
		}
	}
}

// TestChangedArtefactWithMatchingManifest: an artefact changed together with its manifest line (and SHA256SUMS) is
// self-consistent, so Check passes, but Compare against a rebuild reports the digest.
func TestChangedArtefactWithMatchingManifest(t *testing.T) {
	good, m := goodRelease(t)
	bad := filepath.Join(t.TempDir(), "bad")
	copyTree(t, good, bad)
	target := m.Files[0]
	p := filepath.Join(bad, filepath.FromSlash(target.Path))
	flipByte(t, p, func(n int) int { return n / 3 })
	newSHA, err := fileSHA256(bad, target.Path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ManifestName, "SHA256SUMS"} {
		q := filepath.Join(bad, name)
		data, err := os.ReadFile(q)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(q, []byte(strings.ReplaceAll(string(data), target.SHA256, newSHA)), 0o600); err != nil { //nolint:gosec // G703: the test's own temporary tree
			t.Fatal(err)
		}
	}
	// The manifest's own line in SHA256SUMS now differs; fix that too, to make the tree fully self-consistent.
	sums, err := sha256Sums(bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "SHA256SUMS"), sums, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Check(bad)
	if err != nil || len(r.Problems) != 0 {
		t.Fatalf("check of a self-consistent tree: %v %q", err, r.Problems)
	}
	c, err := Compare(good, bad)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Differences) != 1 || !strings.Contains(c.Differences[0], target.Path) {
		t.Fatalf("differences %q", c.Differences)
	}
}

func TestCheckReportsMissingAndUnlisted(t *testing.T) {
	good, m := goodRelease(t)
	dir := filepath.Join(t.TempDir(), "r")
	copyTree(t, good, dir)
	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(m.Archives[0].Path))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kelso-release.txt.sig"), []byte("sig"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Check(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Problems) == 0 || len(r.Unlisted) != 1 || r.Unlisted[0] != "kelso-release.txt.sig" {
		t.Fatalf("problems %q unlisted %q", r.Problems, r.Unlisted)
	}
}

func TestCheckRefusesSymlinks(t *testing.T) {
	good, m := goodRelease(t)
	dir := filepath.Join(t.TempDir(), "r")
	copyTree(t, good, dir)
	p := filepath.Join(dir, filepath.FromSlash(m.Files[0].Path))
	outside := filepath.Join(t.TempDir(), "outside")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, data, 0o600); err != nil { //nolint:gosec // G703: the test's own temporary tree
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, p); err != nil {
		t.Fatal(err)
	}
	r, err := Check(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Problems) == 0 {
		t.Fatal("a symlinked artefact passed")
	}
}

// TestLicencesShipWithEveryArtefact: the licence and notice files are in the release tree, every archive and the added
// layer of every image.
func TestLicencesShipWithEveryArtefact(t *testing.T) {
	good, m := goodRelease(t)
	legal := testPackSpec(t, "").Legal
	want := func(where, dir string, files map[string][]byte) {
		t.Helper()
		for name, data := range legal {
			if got := files[dir+name]; !bytes.Equal(got, data) {
				t.Errorf("%s: %s%s = %q", where, dir, name, got)
			}
		}
	}
	tree := map[string][]byte{}
	for name := range legal {
		tree[name] = mustRead(t, filepath.Join(good, "licenses", name))
	}
	want("release tree", "", tree)
	for _, a := range m.Archives {
		want(a.Path, strings.TrimSuffix(a.Name, ".tar.gz")+"/", untar(t, mustRead(t, filepath.Join(good, filepath.FromSlash(a.Path)))))
	}

	spec := testPackSpec(t, "")
	files := []Entry{}
	for name, data := range legal {
		files = append(files, Entry{Name: "usr/share/doc/kelso/" + name, Mode: 0o444, Data: data})
	}
	is := testImageSpec()
	is.Files = files
	img, err := BuildImage(spec.Base, is)
	if err != nil {
		t.Fatal(err)
	}
	var idx Index
	if err := strictJSON(img.Blobs[img.Index.Digest], &idx); err != nil {
		t.Fatal(err)
	}
	for _, md := range idx.Manifests {
		var im ImageManifest
		if err := strictJSON(img.Blobs[md.Digest], &im); err != nil {
			t.Fatal(err)
		}
		want("image "+md.Platform.String(), "usr/share/doc/kelso/", untar(t, img.Blobs[im.Layers[len(im.Layers)-1].Digest]))
	}
}

func untar(t *testing.T, gz []byte) map[string][]byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = data
	}
}

func TestPackRefuses(t *testing.T) {
	for name, edit := range map[string]func(*PackSpec){
		"existing out":    func(s *PackSpec) { s.Out = t.TempDir() },
		"bad version":     func(s *PackSpec) { s.Version = "0.2" },
		"bad image repo":  func(s *PackSpec) { s.ImageRepo = "GHCR.io/x" },
		"image not built": func(s *PackSpec) { s.Images = []string{"kelso-screen"} },
		"bad extra path":  func(s *PackSpec) { s.Extra[0].Path = "../compose.yaml" },
		"bad builder":     func(s *PackSpec) { s.Builder = "a b" },
		"no licence":      func(s *PackSpec) { delete(s.Legal, "LICENSE") },
		"empty notices":   func(s *PackSpec) { s.Legal["THIRD_PARTY_NOTICES.txt"] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			s := testPackSpec(t, filepath.Join(t.TempDir(), "out"))
			edit(&s)
			if _, err := Pack(s); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("stray file in bin", func(t *testing.T) {
		bin := t.TempDir()
		copyTree(t, helloBinaries(t), bin)
		if err := os.WriteFile(filepath.Join(bin, "linux_amd64", "notes.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		s := testPackSpec(t, filepath.Join(t.TempDir(), "out"))
		s.BinDir = bin
		if _, err := Pack(s); err == nil {
			t.Fatal("accepted")
		}
	})
}

// TestSwappedFieldsAreReported: a manifest whose digests and paths are all right but whose other fields are
// changed (a swapped arch, a renamed binary, an SBOM given to another subject, another format, another image name)
// is a different release. The tree is made fully self-consistent (canonical manifest, SHA256SUMS rewritten), so only
// the comparison with a rebuild can see it, and it must.
func TestSwappedFieldsAreReported(t *testing.T) {
	good, _ := goodRelease(t)
	var cur *Manifest // the manifest being edited
	idx := func(pred func(File) bool) int {
		for i, f := range cur.Files {
			if pred(f) {
				return i
			}
		}
		t.Fatal("no such file line")
		return -1
	}
	cases := map[string]func(m *Manifest){
		"swapped arch": func(m *Manifest) {
			a := idx(func(f File) bool { return f.Name == "kelso-gateway" && f.Arch == "amd64" })
			b := idx(func(f File) bool { return f.Name == "kelso-gateway" && f.Arch == "arm64" })
			m.Files[a].Arch, m.Files[b].Arch = m.Files[b].Arch, m.Files[a].Arch
		},
		"renamed binary": func(m *Manifest) {
			m.Files[idx(func(f File) bool { return f.Name == "kelso" && f.OS == "linux" })].Name = "kelso-broker"
		},
		"os changed":   func(m *Manifest) { m.Files[idx(func(f File) bool { return f.OS == "windows" })].OS = "linux" },
		"archive arch": func(m *Manifest) { m.Archives[0].Arch = "riscv64" },
		"sbom subject": func(m *Manifest) {
			m.SBOMs[0].Subject, m.SBOMs[len(m.SBOMs)-1].Subject = m.SBOMs[len(m.SBOMs)-1].Subject, m.SBOMs[0].Subject
		},
		"sbom format": func(m *Manifest) {
			if m.SBOMs[0].Format == FormatSPDX {
				m.SBOMs[0].Format = FormatCycloneDX
			} else {
				m.SBOMs[0].Format = FormatSPDX
			}
		},
		"oci name":   func(m *Manifest) { m.OCI[0].Name = "kelso-other"; m.Images[0].Name = "kelso-other" },
		"extra line": func(m *Manifest) { m.Extra = append(m.Extra, "note added") },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			bad := filepath.Join(t.TempDir(), "bad")
			copyTree(t, good, bad)
			mm, err := ParseManifest(mustRead(t, filepath.Join(bad, ManifestName)))
			if err != nil {
				t.Fatal(err)
			}
			cur = mm
			edit(mm)
			if err := os.WriteFile(filepath.Join(bad, ManifestName), mm.Marshal(), 0o600); err != nil {
				t.Fatal(err)
			}
			sums, err := sha256Sums(bad)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bad, "SHA256SUMS"), sums, 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Compare(good, bad)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Differences) == 0 {
				t.Fatal("a changed manifest field went unreported")
			}
		})
	}
}

func TestNonCanonicalManifestIsReported(t *testing.T) {
	good, _ := goodRelease(t)
	bad := filepath.Join(t.TempDir(), "bad")
	copyTree(t, good, bad)
	data := mustRead(t, filepath.Join(bad, ManifestName))
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	lines[5], lines[6] = lines[6], lines[5] // two artefact lines out of order
	if err := os.WriteFile(filepath.Join(bad, ManifestName), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sums, err := sha256Sums(bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "SHA256SUMS"), sums, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Check(bad)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "canonical") {
		t.Fatalf("problems %q", r.Problems)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
