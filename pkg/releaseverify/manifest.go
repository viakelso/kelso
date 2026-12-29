package releaseverify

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

// ManifestName is the release manifest's file name (scripts/release/build.md).
const ManifestName = "kelso-release.txt"

// MaxManifestSize bounds the manifest (as scripts/release/buildtool does).
const MaxManifestSize = 1 << 20

var (
	reHex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	reVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	reName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	rePath    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]*$`)
	reImage   = regexp.MustCompile(`^([a-z0-9.:/_-]+)@sha256:([0-9a-f]{64})$`)
)

// Manifest is a parsed release manifest (format 1). Lines of kinds this reader doesn't know are kept in Unknown, as
// the format asks; VerifyRelease refuses a release that has any (it can't check them).
type Manifest struct {
	Version   string
	SourceURI string
	Commit    string
	Epoch     int64
	Builder   string
	Files     []Artefact // file lines
	Archives  []Artefact // archive lines
	Images    []ImageRef
	OCI       []Artefact // oci lines (Name is the image name)
	SBOMs     []SBOMRef
	// Provenance is the unsigned SLSA statement the buildtool writes.
	Provenance []Artefact
	Unknown    []string
}

// Artefact is a file of the release with its digest.
type Artefact struct {
	Name, OS, Arch, SHA256, Path string
}

// ImageRef is an image line: its repository and index digest.
type ImageRef struct {
	Name, Repository, Digest string // Digest: 64 hex, without "sha256:"
}

// SBOMRef is an sbom line.
type SBOMRef struct {
	Format, Subject, SHA256, Path string
}

// ValidPath reports whether p is a relative path without ".", ".." or empty segments.
func ValidPath(p string) bool {
	if !rePath.MatchString(p) {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// ParseManifest reads a release manifest.
func ParseManifest(data []byte) (*Manifest, error) {
	if len(data) > MaxManifestSize {
		return nil, errors.New("manifest: too large")
	}
	if !bytes.HasPrefix(data, []byte("kelso-release 1\n")) {
		return nil, errors.New("manifest: not a kelso release manifest (format 1)")
	}
	m := &Manifest{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, MaxManifestSize)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if n == 1 {
			continue
		}
		f := strings.Split(line, " ")
		if slices.Contains(f, "") {
			return nil, fmt.Errorf("manifest: line %d: empty field", n)
		}
		bad := func(what string) error { return fmt.Errorf("manifest: line %d: malformed %s line", n, what) }
		header := func() error {
			if seen[f[0]] {
				return fmt.Errorf("manifest: line %d: a second %s line", n, f[0])
			}
			seen[f[0]] = true
			return nil
		}
		switch f[0] {
		case "version":
			if len(f) != 2 || !reVersion.MatchString(f[1]) {
				return nil, bad("version")
			}
			m.Version = f[1]
		case "source":
			if len(f) != 3 || !reCommit.MatchString(f[2]) {
				return nil, bad("source")
			}
			m.SourceURI, m.Commit = f[1], f[2]
		case "epoch":
			if len(f) != 2 {
				return nil, bad("epoch")
			}
			v, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil || v < 0 {
				return nil, bad("epoch")
			}
			m.Epoch = v
		case "builder":
			if len(f) != 2 {
				return nil, bad("builder")
			}
			m.Builder = f[1]
		case "file", "archive":
			if len(f) != 6 || !reName.MatchString(f[1]) || !reHex64.MatchString(f[4]) || !ValidPath(f[5]) {
				return nil, bad(f[0])
			}
			a := Artefact{Name: f[1], OS: f[2], Arch: f[3], SHA256: f[4], Path: f[5]}
			if f[0] == "file" {
				m.Files = append(m.Files, a)
			} else {
				m.Archives = append(m.Archives, a)
			}
		case "image":
			sub := reImage.FindStringSubmatch(f[len(f)-1])
			if len(f) != 3 || !reName.MatchString(f[1]) || sub == nil {
				return nil, bad("image")
			}
			m.Images = append(m.Images, ImageRef{Name: f[1], Repository: sub[1], Digest: sub[2]})
		case "oci":
			if len(f) != 4 || !reName.MatchString(f[1]) || !reHex64.MatchString(f[2]) || !ValidPath(f[3]) {
				return nil, bad("oci")
			}
			m.OCI = append(m.OCI, Artefact{Name: f[1], SHA256: f[2], Path: f[3]})
		case "sbom":
			if len(f) != 5 || (f[1] != "spdx" && f[1] != "cyclonedx") || !reHex64.MatchString(f[3]) || !ValidPath(f[4]) {
				return nil, bad("sbom")
			}
			m.SBOMs = append(m.SBOMs, SBOMRef{Format: f[1], Subject: f[2], SHA256: f[3], Path: f[4]})
		case "provenance":
			if len(f) != 3 || !reHex64.MatchString(f[1]) || !ValidPath(f[2]) {
				return nil, bad("provenance")
			}
			m.Provenance = append(m.Provenance, Artefact{SHA256: f[1], Path: f[2]})
		default:
			m.Unknown = append(m.Unknown, line)
			continue
		}
		if f[0] == "version" || f[0] == "source" || f[0] == "epoch" || f[0] == "builder" {
			if err := header(); err != nil {
				return nil, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if m.Version == "" || m.Commit == "" || m.Builder == "" {
		return nil, errors.New("manifest: no version, source or builder line")
	}
	return m, nil
}
