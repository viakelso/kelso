package release

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ToolName names this generator in SBOMs.
const ToolName = "kelso-release-buildtool"

// SBOMNamespace is the base of SPDX document namespaces.
const SBOMNamespace = "https://viakelso.com/kelso/sbom"

// ExtraFile is a file the release carries as is (the compose files), listed with os and arch "any".
type ExtraFile struct {
	Name string // the manifest name (compose.yaml)
	Path string // the path in the release tree (compose/compose.yaml)
	Data []byte
}

// PackSpec is what Pack assembles.
type PackSpec struct {
	// BinDir holds the built binaries as <os>_<arch>/<command>[.exe].
	BinDir string
	// Out is the release tree to write; it must not exist yet.
	Out string

	Version string
	Source  Source
	Epoch   int64
	Builder string

	// Base is the base image, read from the cache, and BaseRef its pinned reference.
	Base    *BaseImage
	BaseRef BaseRef
	// ImageRepo is the repository prefix of the images (registry/namespace); nothing is pushed there.
	ImageRepo string
	// Images are the commands built as images, for every linux platform they were built for.
	Images []string

	Extra []ExtraFile
	// Legal are the licence and notice files (LICENSE, NOTICE, THIRD_PARTY_NOTICES.txt) by name. Each goes into the
	// release tree under licenses/, into every archive and into every image under /usr/share/doc/kelso/.
	Legal map[string][]byte
	// NPM lists, per command, the npm packages built into it (the gateway embeds the web admin).
	NPM map[string][]Component
	// Toolchain is recorded in the provenance (go, node, pnpm).
	Toolchain map[string]string
}

var (
	rePlatformDir = regexp.MustCompile(`^([a-z0-9]+)_([a-z0-9]+)$`)
	reCommand     = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*)(\.exe)?$`)
	reImageRepo   = regexp.MustCompile(`^[a-z0-9.:-]+(/[a-z0-9._-]+)*$`)
)

type binary struct {
	cmd, os, arch, path string
	data                []byte
	sha                 string
	main                Component
	deps                []Component
}

// Pack writes the release tree: the binaries per platform, the extra files, an archive per platform, the images as
// OCI layouts, an SPDX and a CycloneDX SBOM per binary, archive and image, the provenance statement, the manifest and
// SHA256SUMS. Every byte depends only on the spec, never on the time, user, umask, time zone or host.
func Pack(spec PackSpec) (*Manifest, error) {
	if !ValidVersion(spec.Version) {
		return nil, fmt.Errorf("pack: invalid version %q", spec.Version)
	}
	if spec.Epoch < 0 {
		return nil, errors.New("pack: invalid epoch")
	}
	if !reCommit.MatchString(spec.Source.Commit) || !reURI.MatchString(spec.Source.URI) || !reURI.MatchString(spec.Builder) {
		return nil, errors.New("pack: invalid source or builder")
	}
	if spec.Base == nil {
		return nil, errors.New("pack: no base image")
	}
	if !reImageRepo.MatchString(spec.ImageRepo) {
		return nil, fmt.Errorf("pack: invalid image repository %q", spec.ImageRepo)
	}
	if _, err := os.Lstat(spec.Out); err == nil {
		return nil, fmt.Errorf("pack: %s exists; give a new directory", spec.Out)
	}
	epoch := time.Unix(spec.Epoch, 0).UTC()
	m := &Manifest{Version: spec.Version, Source: spec.Source, Epoch: spec.Epoch, Builder: spec.Builder}
	w := &writer{root: spec.Out}

	bins, err := readBinaries(spec)
	if err != nil {
		return nil, err
	}
	// Everything that can be refused is refused before anything is written.
	if len(spec.Legal["LICENSE"]) == 0 {
		return nil, errors.New("pack: no LICENSE")
	}
	extra := slices.Clone(spec.Extra)
	for _, name := range slices.Sorted(maps.Keys(spec.Legal)) {
		if len(spec.Legal[name]) == 0 {
			return nil, fmt.Errorf("pack: %s is empty", name)
		}
		extra = append(extra, ExtraFile{Name: name, Path: "licenses/" + name, Data: spec.Legal[name]})
	}
	for _, x := range extra {
		if !reName.MatchString(x.Name) || !ValidPath(x.Path) {
			return nil, fmt.Errorf("pack: invalid extra file %q at %q", x.Name, x.Path)
		}
	}
	for _, name := range spec.Images {
		if !slices.ContainsFunc(bins, func(b *binary) bool { return b.cmd == name && b.os == "linux" }) {
			return nil, fmt.Errorf("pack: no linux build of %s for its image", name)
		}
	}
	type sbomJob struct {
		subject Subject
		comps   []Component
	}
	var sboms []sbomJob
	var subjects []ResourceDescriptor
	addSubject := func(name, sha string) {
		subjects = append(subjects, ResourceDescriptor{Name: name, Digest: map[string]string{"sha256": sha}})
	}

	// Binaries.
	platforms := map[string][]*binary{}
	for _, b := range bins {
		if err := w.write(b.path, b.data, 0o755); err != nil {
			return nil, err
		}
		m.Files = append(m.Files, File{Name: b.cmd, OS: b.os, Arch: b.arch, SHA256: b.sha, Path: b.path})
		addSubject(b.path, b.sha)
		sboms = append(sboms, sbomJob{Subject{Name: b.path, Type: "application", Version: spec.Version, SHA256: b.sha},
			b.deps})
		platforms[b.os+"/"+b.arch] = append(platforms[b.os+"/"+b.arch], b)
	}

	// Extra files.
	for _, x := range extra {
		if err := w.write(x.Path, x.Data, 0o644); err != nil {
			return nil, err
		}
		sha := SHA256Hex(x.Data)
		m.Files = append(m.Files, File{Name: x.Name, OS: "any", Arch: "any", SHA256: sha, Path: x.Path})
		addSubject(x.Path, sha)
	}

	// Archives, one per platform, built in parallel (compression is most of the time).
	type archived struct {
		plat, path string
		data       []byte
		err        error
	}
	plats := slices.Sorted(maps.Keys(platforms))
	results := make([]archived, len(plats))
	var wg sync.WaitGroup
	for i, plat := range plats {
		wg.Go(func() {
			goos, arch, _ := strings.Cut(plat, "/")
			dir := fmt.Sprintf("kelso_%s_%s_%s", spec.Version, goos, arch)
			var entries []Entry
			for name, data := range spec.Legal {
				entries = append(entries, Entry{Name: dir + "/" + name, Mode: 0o644, Data: data})
			}
			for _, b := range platforms[plat] {
				entries = append(entries, Entry{Name: dir + "/" + path.Base(b.path), Mode: 0o755, Data: b.data})
			}
			data, err := TarGz(entries, epoch)
			results[i] = archived{plat: plat, path: "archives/" + dir + ".tar.gz", data: data, err: err}
		})
	}
	wg.Wait()
	for _, a := range results {
		if a.err != nil {
			return nil, a.err
		}
		if err := w.write(a.path, a.data, 0o644); err != nil {
			return nil, err
		}
		goos, arch, _ := strings.Cut(a.plat, "/")
		sha := SHA256Hex(a.data)
		m.Archives = append(m.Archives, File{Name: path.Base(a.path), OS: goos, Arch: arch, SHA256: sha, Path: a.path})
		addSubject(a.path, sha)
		var comps []Component
		for _, b := range platforms[a.plat] {
			comps = append(comps, withHash(b.main, b.sha))
			comps = append(comps, b.deps...)
		}
		sboms = append(sboms, sbomJob{Subject{Name: a.path, Type: "file", Version: spec.Version, SHA256: sha}, comps})
	}

	// Images.
	src := strings.TrimPrefix(spec.Source.URI, "git+")
	for _, name := range slices.Sorted(slices.Values(spec.Images)) {
		img := ImageSpec{Binaries: map[string][]byte{}, Path: "/usr/local/bin/kelso", User: "65532:65532",
			Epoch: epoch, CreatedBy: "kelso release build: " + name + " at /usr/local/bin/kelso",
			Labels: map[string]string{
				"org.opencontainers.image.title":    name,
				"org.opencontainers.image.version":  spec.Version,
				"org.opencontainers.image.revision": spec.Source.Commit,
				"org.opencontainers.image.source":   src,
				"org.opencontainers.image.created":  epoch.Format(time.RFC3339),
				"org.opencontainers.image.licenses": "Apache-2.0",
			}}
		for f, data := range spec.Legal {
			img.Files = append(img.Files, Entry{Name: "usr/share/doc/kelso/" + f, Mode: 0o444, Data: data})
		}
		var comps []Component
		for _, b := range bins {
			if b.cmd == name && b.os == "linux" {
				img.Binaries[b.os+"/"+b.arch] = b.data
				comps = append(comps, withHash(b.main, b.sha))
				comps = append(comps, b.deps...)
			}
		}
		if len(img.Binaries) == 0 {
			return nil, fmt.Errorf("pack: no linux build of %s for its image", name)
		}
		built, err := BuildImage(spec.Base, img)
		if err != nil {
			return nil, err
		}
		repo := spec.ImageRepo + "/" + name
		layout, err := Layout(built, repo, spec.Version, epoch)
		if err != nil {
			return nil, err
		}
		p := "images/" + name + ".oci.tar"
		if err := w.write(p, layout, 0o644); err != nil {
			return nil, err
		}
		hexd := strings.TrimPrefix(built.Index.Digest, "sha256:")
		m.Images = append(m.Images, Image{Name: name, Repository: repo, Digest: built.Index.Digest})
		sha := SHA256Hex(layout)
		m.OCI = append(m.OCI, OCI{Name: name, SHA256: sha, Path: p})
		addSubject(p, sha)
		addSubject(repo, hexd)
		comps = append(comps, Component{Type: "container", Name: spec.BaseRef.Registry + "/" + spec.BaseRef.Repository,
			Version: spec.BaseRef.Digest, PURL: OCIPURL(spec.BaseRef.Registry+"/"+spec.BaseRef.Repository, spec.BaseRef.Digest)})
		for _, plat := range slices.Sorted(maps.Keys(img.Binaries)) {
			pkgs, err := BasePackages(spec.Base, plat)
			if err != nil {
				return nil, err
			}
			comps = append(comps, pkgs...)
		}
		sboms = append(sboms, sbomJob{Subject{Name: "image:" + name, Type: "container", Version: spec.Version, SHA256: hexd}, comps})
	}

	// SBOMs.
	for _, j := range sboms {
		in := SBOMInput{Subject: j.subject, Components: j.comps, Epoch: epoch, Namespace: SBOMNamespace, Tool: ToolName}
		base := "sbom/" + strings.NewReplacer("/", "_", ":", "_").Replace(j.subject.Name)
		for _, f := range []struct {
			format, ext string
			gen         func(SBOMInput) ([]byte, error)
		}{{FormatSPDX, ".spdx.json", SPDX}, {FormatCycloneDX, ".cdx.json", CycloneDX}} {
			data, err := f.gen(in)
			if err != nil {
				return nil, err
			}
			p := base + f.ext
			if err := w.write(p, data, 0o644); err != nil {
				return nil, err
			}
			sha := SHA256Hex(data)
			m.SBOMs = append(m.SBOMs, SBOMRef{Format: f.format, Subject: j.subject.Name, SHA256: sha, Path: p})
			addSubject(p, sha)
		}
	}

	// Provenance.
	prov, err := MakeProvenance(ProvenanceInput{Version: spec.Version, Source: spec.Source, Epoch: spec.Epoch,
		Builder: spec.Builder, Platforms: plats, Toolchain: spec.Toolchain, Base: spec.BaseRef, Subjects: subjects})
	if err != nil {
		return nil, err
	}
	const provPath = "provenance/kelso-release.intoto.json"
	if err := w.write(provPath, prov, 0o644); err != nil {
		return nil, err
	}
	m.Provenance = []Blob{{SHA256: SHA256Hex(prov), Path: provPath}}

	// The manifest must read back as what was written.
	data := m.Marshal()
	if _, err := ParseManifest(data); err != nil {
		return nil, fmt.Errorf("pack: the manifest doesn't parse: %w", err)
	}
	if err := w.write(ManifestName, data, 0o644); err != nil {
		return nil, err
	}
	sums, err := sha256Sums(spec.Out)
	if err != nil {
		return nil, err
	}
	if err := w.write("SHA256SUMS", sums, 0o644); err != nil {
		return nil, err
	}
	return m, nil
}

func withHash(c Component, sha string) Component {
	c.SHA256 = sha
	return c
}

func readBinaries(spec PackSpec) ([]*binary, error) {
	dirs, err := os.ReadDir(spec.BinDir)
	if err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}
	var out []*binary
	for _, d := range dirs {
		sm := rePlatformDir.FindStringSubmatch(d.Name())
		if !d.IsDir() || sm == nil {
			return nil, fmt.Errorf("pack: unexpected %s in the binaries directory", d.Name())
		}
		files, err := os.ReadDir(filepath.Join(spec.BinDir, d.Name()))
		if err != nil {
			return nil, fmt.Errorf("pack: %w", err)
		}
		for _, f := range files {
			cm := reCommand.FindStringSubmatch(f.Name())
			if !f.Type().IsRegular() || cm == nil || (cm[2] == ".exe") != (sm[1] == "windows") {
				return nil, fmt.Errorf("pack: unexpected %s/%s in the binaries directory", d.Name(), f.Name())
			}
			data, err := os.ReadFile(filepath.Join(spec.BinDir, d.Name(), f.Name()))
			if err != nil {
				return nil, fmt.Errorf("pack: %w", err)
			}
			b := &binary{cmd: cm[1], os: sm[1], arch: sm[2], path: d.Name() + "/" + f.Name(), data: data, sha: SHA256Hex(data)}
			b.main, b.deps, err = GoComponents(data, spec.Version)
			if err != nil {
				return nil, fmt.Errorf("pack: %s: %w", b.path, err)
			}
			b.deps = append(b.deps, spec.NPM[b.cmd]...)
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("pack: no binaries")
	}
	return out, nil
}

type writer struct{ root string }

// write writes data at rel under the root with the given mode, whatever the umask.
func (w *writer) write(rel string, data []byte, mode os.FileMode) error {
	if !ValidPath(rel) {
		return fmt.Errorf("pack: invalid path %q", rel)
	}
	p := filepath.Join(w.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // G301: a release tree is public
		return err
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		return err
	}
	return os.Chmod(p, mode)
}

// sha256Sums lists every regular file under root but SHA256SUMS, sorted, in sha256sum's format.
func sha256Sums(root string) ([]byte, error) {
	files, err := treeFiles(root)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for _, f := range files {
		if f == "SHA256SUMS" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f))) //nolint:gosec // G304: files of the tree being packed
		if err != nil {
			return nil, err
		}
		b.WriteString(SHA256Hex(data) + "  " + f + "\n")
	}
	return []byte(b.String()), nil
}

// treeFiles lists the regular files under root, slash-separated and sorted; anything else is an error.
func treeFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", strconv.Quote(rel))
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	slices.Sort(out)
	return out, err
}
