// Package release builds and checks kelso's reproducible release tree (17 Release):
// deterministic archives, OCI images on a base pinned by digest, SBOMs (SPDX and CycloneDX), an SLSA v1 provenance
// statement and the release manifest, kelso-release.txt, which lists the digest of every artefact.
//
// Nothing here signs or publishes. The manifest is what gets signed (scripts/release/signing.md); the format below
// is a contract (docs/design/36-contracts.md, How a contract may change). An addition is a new line kind, so the
// installer and the verifier keep reading older and newer manifests alike.
package release

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ManifestName is the manifest's file name in a release tree.
const ManifestName = "kelso-release.txt"

// ManifestHeader is the manifest's first line: format 1.
const ManifestHeader = "kelso-release 1"

// MaxManifestSize bounds the manifest a parser reads; a real one is a few kilobytes.
const MaxManifestSize = 1 << 20

// Manifest is kelso-release.txt. It is line based so that a POSIX shell reads it with awk:
//
//	kelso-release 1
//	version <vX.Y.Z[-pre]>
//	source <source URI> <git commit, 40 hex>
//	epoch <SOURCE_DATE_EPOCH, seconds>
//	builder <builder id URI>
//	file <name> <os|any> <arch|any> <sha256 hex> <path>
//	archive <name> <os> <arch> <sha256 hex> <path>
//	image <name> <repository@sha256:<hex>>
//	oci <name> <sha256 hex> <path>
//	sbom <spdx|cyclonedx> <subject> <sha256 hex> <path>
//	provenance <sha256 hex> <path>
//
// Fields are separated by one space; no field is empty or holds a space. `file` lines are what the installer
// downloads (the binaries per platform and the compose files); `archive` lines the per-platform archives; `image`
// lines the multi-arch image index of each image, by digest; `oci` lines the OCI image layout (a tar) that holds that
// image; `sbom` lines an SBOM of the artefact at <subject> (a path in the tree, or `image:<name>`); the `provenance`
// line the SLSA v1 provenance statement. A line of an unknown kind is kept verbatim (Extra), so that a later
// addition to the format doesn't break an older reader; it must still be one well-formed line.
type Manifest struct {
	Version    string
	Source     Source
	Epoch      int64
	Builder    string
	Files      []File
	Archives   []File
	Images     []Image
	OCI        []OCI
	SBOMs      []SBOMRef
	Provenance []Blob
	// Extra holds lines of kinds this reader doesn't know, verbatim.
	Extra []string
}

// Source is the source a release was built from.
type Source struct {
	URI    string
	Commit string
}

// File is a `file` or `archive` line.
type File struct {
	Name   string
	OS     string
	Arch   string
	SHA256 string
	Path   string
}

// Image is an `image` line: the image's repository and the digest of its multi-arch index.
type Image struct {
	Name       string
	Repository string
	Digest     string // sha256:<hex>
}

// Ref is the image's reference pinned by digest, as the installer reads it.
func (i Image) Ref() string { return i.Repository + "@" + i.Digest }

// OCI is an `oci` line: the OCI image layout (a tar) that holds image Name.
type OCI struct {
	Name   string
	SHA256 string
	Path   string
}

// SBOMRef is an `sbom` line.
type SBOMRef struct {
	Format  string // spdx | cyclonedx
	Subject string // a path in the tree, or image:<name>
	SHA256  string
	Path    string
}

// Blob is a `provenance` line.
type Blob struct {
	SHA256 string
	Path   string
}

// SBOM formats.
const (
	FormatSPDX      = "spdx"
	FormatCycloneDX = "cyclonedx"
)

var (
	reVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)
	reName    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	reOS      = regexp.MustCompile(`^[a-z0-9]+$`)
	reHex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	rePath    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]*$`)
	reURI     = regexp.MustCompile(`^[a-z][a-z0-9+.-]*:[\x21-\x7e]+$`)
	reRepo    = regexp.MustCompile(`^[a-z0-9.:/_-]+$`)
	reKind    = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	reSubject = regexp.MustCompile(`^(image:[A-Za-z0-9_][A-Za-z0-9._-]*|[A-Za-z0-9_][A-Za-z0-9._/-]*)$`)
)

// ValidVersion reports whether v is a release version (vX.Y.Z with an optional pre-release).
func ValidVersion(v string) bool { return len(v) <= 128 && reVersion.MatchString(v) }

// ValidPath reports whether p is a path the installer accepts: relative, no empty, `.` or `..` segment, and only
// characters a shell reads safely.
func ValidPath(p string) bool {
	if len(p) > 512 || !rePath.MatchString(p) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validDigest(d string) bool {
	hex, ok := strings.CutPrefix(d, "sha256:")
	return ok && reHex.MatchString(hex)
}

// ParseManifest reads a manifest. It refuses anything malformed: a wrong header, a missing or repeated header field,
// a malformed field, a duplicate artefact path, or a manifest over MaxManifestSize.
func ParseManifest(data []byte) (*Manifest, error) {
	if len(data) > MaxManifestSize {
		return nil, errors.New("manifest: too large")
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		return nil, errors.New("manifest: must end with a newline")
	}
	for _, c := range data {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return nil, errors.New("manifest: a byte that is not printable ASCII")
		}
	}
	m := &Manifest{}
	seen := map[string]bool{}
	paths := map[string]bool{}
	addPath := func(p string) error {
		if paths[p] {
			return fmt.Errorf("manifest: path %q listed twice", p)
		}
		paths[p] = true
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), MaxManifestSize)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if n == 1 {
			if line != ManifestHeader {
				return nil, fmt.Errorf("manifest: not a kelso release manifest (format 1)")
			}
			continue
		}
		f := strings.Split(line, " ")
		for _, x := range f {
			if x == "" {
				return nil, fmt.Errorf("manifest: line %d: empty field", n)
			}
		}
		bad := func(what string) error { return fmt.Errorf("manifest: line %d: malformed %s line", n, what) }
		kind := f[0]
		switch kind {
		case "version", "source", "epoch", "builder":
			if seen[kind] {
				return nil, fmt.Errorf("manifest: line %d: %s given twice", n, kind)
			}
			seen[kind] = true
		}
		switch kind {
		case "version":
			if len(f) != 2 || !ValidVersion(f[1]) {
				return nil, bad(kind)
			}
			m.Version = f[1]
		case "source":
			if len(f) != 3 || len(f[1]) > 512 || !reURI.MatchString(f[1]) || !reCommit.MatchString(f[2]) {
				return nil, bad(kind)
			}
			m.Source = Source{URI: f[1], Commit: f[2]}
		case "epoch":
			if len(f) != 2 {
				return nil, bad(kind)
			}
			e, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil || e < 0 || strconv.FormatInt(e, 10) != f[1] {
				return nil, bad(kind)
			}
			m.Epoch = e
		case "builder":
			if len(f) != 2 || len(f[1]) > 512 || !reURI.MatchString(f[1]) {
				return nil, bad(kind)
			}
			m.Builder = f[1]
		case "file", "archive":
			if len(f) != 6 || !reName.MatchString(f[1]) || !reOS.MatchString(f[2]) || !reOS.MatchString(f[3]) ||
				!reHex.MatchString(f[4]) || !ValidPath(f[5]) {
				return nil, bad(kind)
			}
			if err := addPath(f[5]); err != nil {
				return nil, err
			}
			x := File{Name: f[1], OS: f[2], Arch: f[3], SHA256: f[4], Path: f[5]}
			if kind == "file" {
				m.Files = append(m.Files, x)
			} else {
				m.Archives = append(m.Archives, x)
			}
		case "image":
			if len(f) != 3 || !reName.MatchString(f[1]) {
				return nil, bad(kind)
			}
			repo, dig, ok := strings.Cut(f[2], "@")
			if !ok || len(repo) > 256 || !reRepo.MatchString(repo) || !validDigest(dig) {
				return nil, bad(kind)
			}
			m.Images = append(m.Images, Image{Name: f[1], Repository: repo, Digest: dig})
		case "oci":
			if len(f) != 4 || !reName.MatchString(f[1]) || !reHex.MatchString(f[2]) || !ValidPath(f[3]) {
				return nil, bad(kind)
			}
			if err := addPath(f[3]); err != nil {
				return nil, err
			}
			m.OCI = append(m.OCI, OCI{Name: f[1], SHA256: f[2], Path: f[3]})
		case "sbom":
			if len(f) != 5 || (f[1] != FormatSPDX && f[1] != FormatCycloneDX) || len(f[2]) > 512 ||
				!reSubject.MatchString(f[2]) || !reHex.MatchString(f[3]) || !ValidPath(f[4]) {
				return nil, bad(kind)
			}
			if err := addPath(f[4]); err != nil {
				return nil, err
			}
			m.SBOMs = append(m.SBOMs, SBOMRef{Format: f[1], Subject: f[2], SHA256: f[3], Path: f[4]})
		case "provenance":
			if len(f) != 3 || !reHex.MatchString(f[1]) || !ValidPath(f[2]) {
				return nil, bad(kind)
			}
			if err := addPath(f[2]); err != nil {
				return nil, err
			}
			m.Provenance = append(m.Provenance, Blob{SHA256: f[1], Path: f[2]})
		default:
			if !reKind.MatchString(kind) || len(line) > 4096 || !printable(line) {
				return nil, fmt.Errorf("manifest: line %d: malformed line", n)
			}
			m.Extra = append(m.Extra, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if n == 0 {
		return nil, errors.New("manifest: empty")
	}
	for _, k := range []string{"version", "source", "epoch", "builder"} {
		if !seen[k] {
			return nil, fmt.Errorf("manifest: no %s line", k)
		}
	}
	images := map[string]bool{}
	for _, im := range m.Images {
		if images[im.Name] {
			return nil, fmt.Errorf("manifest: image %q listed twice", im.Name)
		}
		images[im.Name] = true
	}
	return m, nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Marshal writes the manifest in its canonical form: the header fields in the order above, then the artefact lines
// grouped by kind in the order above and sorted by path (images by name) within a kind, then Extra sorted. Two
// manifests that list the same artefacts marshal to the same bytes.
func (m *Manifest) Marshal() []byte {
	var b bytes.Buffer
	b.WriteString(ManifestHeader + "\n")
	fmt.Fprintf(&b, "version %s\n", m.Version)
	fmt.Fprintf(&b, "source %s %s\n", m.Source.URI, m.Source.Commit)
	fmt.Fprintf(&b, "epoch %d\n", m.Epoch)
	fmt.Fprintf(&b, "builder %s\n", m.Builder)
	byPath := func(a, b File) int { return strings.Compare(a.Path, b.Path) }
	for _, f := range sortedCopy(m.Files, byPath) {
		fmt.Fprintf(&b, "file %s %s %s %s %s\n", f.Name, f.OS, f.Arch, f.SHA256, f.Path)
	}
	for _, f := range sortedCopy(m.Archives, byPath) {
		fmt.Fprintf(&b, "archive %s %s %s %s %s\n", f.Name, f.OS, f.Arch, f.SHA256, f.Path)
	}
	for _, i := range sortedCopy(m.Images, func(a, b Image) int { return strings.Compare(a.Name, b.Name) }) {
		fmt.Fprintf(&b, "image %s %s\n", i.Name, i.Ref())
	}
	for _, o := range sortedCopy(m.OCI, func(a, b OCI) int { return strings.Compare(a.Path, b.Path) }) {
		fmt.Fprintf(&b, "oci %s %s %s\n", o.Name, o.SHA256, o.Path)
	}
	for _, s := range sortedCopy(m.SBOMs, func(a, b SBOMRef) int { return strings.Compare(a.Path, b.Path) }) {
		fmt.Fprintf(&b, "sbom %s %s %s %s\n", s.Format, s.Subject, s.SHA256, s.Path)
	}
	for _, p := range sortedCopy(m.Provenance, func(a, b Blob) int { return strings.Compare(a.Path, b.Path) }) {
		fmt.Fprintf(&b, "provenance %s %s\n", p.SHA256, p.Path)
	}
	for _, e := range sortedCopy(m.Extra, strings.Compare) {
		b.WriteString(e + "\n")
	}
	return b.Bytes()
}

func sortedCopy[T any](s []T, cmp func(a, b T) int) []T {
	c := slices.Clone(s)
	slices.SortStableFunc(c, cmp)
	return c
}

// Digest is one artefact line of the manifest, for comparing two manifests entry by entry.
type Digest struct {
	Kind   string // file, archive, image, oci, sbom, provenance, or the kind of an Extra line
	Key    string // the path, or image:<name>, or the Extra line itself
	Digest string // sha256 hex, or the image reference
	// Line is the whole canonical line. Every field of it is significant: two manifests agree on an artefact only
	// when the lines are equal, so a swapped name, os, arch, format or subject is a difference, not only a digest.
	Line string
}

// Digests lists every artefact line in the manifest, keyed so that two manifests can be compared entry by entry.
func (m *Manifest) Digests() []Digest {
	var out []Digest
	for _, f := range m.Files {
		out = append(out, Digest{"file", f.Path, f.SHA256, fmt.Sprintf("file %s %s %s %s %s", f.Name, f.OS, f.Arch, f.SHA256, f.Path)})
	}
	for _, f := range m.Archives {
		out = append(out, Digest{"archive", f.Path, f.SHA256, fmt.Sprintf("archive %s %s %s %s %s", f.Name, f.OS, f.Arch, f.SHA256, f.Path)})
	}
	for _, i := range m.Images {
		out = append(out, Digest{"image", "image:" + i.Name, i.Ref(), fmt.Sprintf("image %s %s", i.Name, i.Ref())})
	}
	for _, o := range m.OCI {
		out = append(out, Digest{"oci", o.Path, o.SHA256, fmt.Sprintf("oci %s %s %s", o.Name, o.SHA256, o.Path)})
	}
	for _, s := range m.SBOMs {
		out = append(out, Digest{"sbom", s.Path, s.SHA256, fmt.Sprintf("sbom %s %s %s %s", s.Format, s.Subject, s.SHA256, s.Path)})
	}
	for _, p := range m.Provenance {
		out = append(out, Digest{"provenance", p.Path, p.SHA256, fmt.Sprintf("provenance %s %s", p.SHA256, p.Path)})
	}
	for _, e := range m.Extra {
		k, _, _ := strings.Cut(e, " ")
		out = append(out, Digest{k, e, e, e})
	}
	slices.SortFunc(out, func(a, b Digest) int { return strings.Compare(a.Key, b.Key) })
	return out
}
