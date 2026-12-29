// Package downloads serves the kelso CLI builds of the release the gateway was installed from (22 Screens: Connect a
// CLI or agent). The directory has the release layout, <os>_<arch>/kelso (kelso.exe on Windows), as
// scripts/dist.sh writes it and deploy/install.sh copies it from the release it verified. The set is read once at
// start: each file's SHA-256 and size are computed then, so the listing and the served bytes agree until restart.
// The licence and notice files of the release are in licenses/ and are served beside the builds.
//
// The files are public release files: they are served without authentication, as attachments, with nosniff
// and a CSP that runs nothing. Only names on an allow-list are served; nothing else in the directory is reachable.
package downloads

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Prefix is the URL path the files are served under.
const Prefix = "/downloads/cli/"

// maxFile bounds a file read at start (a static CLI build is ~20 MB).
const maxFile = 256 << 20

var (
	oses   = []string{"linux", "darwin", "windows", "freebsd"}
	arches = []string{"amd64", "arm64"}
	// licenceNames are the licence and notice files a release carries (scripts/notices.sh).
	licenceNames = []string{"LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt"}
)

// File is one CLI build.
type File struct {
	OS, Arch, Name string
	SHA256         string // hex
	Size           int64
	URL            string // Prefix + <os>_<arch>/<name>
	data           []byte
}

// Set is the builds found in a directory. The zero Set (and a nil *Set) serves nothing.
type Set struct {
	Version string
	Files   []File
	// Licences are the licence and notice files of the builds, by name, those of licenceNames the directory has.
	Licences []string
	licences map[string][]byte
	mod      time.Time
}

// Open reads the builds in dir. An empty dir gives an empty set; a dir that doesn't exist is an error, so a typo in
// --cli-downloads is noticed at start.
func Open(dir string) (*Set, error) {
	if dir == "" {
		return &Set{}, nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("cli downloads: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("cli downloads: %s is not a directory", dir)
	}
	s := &Set{mod: fi.ModTime()}
	if v, err := os.ReadFile(filepath.Join(dir, "VERSION")); err == nil { //nolint:gosec // G304: the operator's --cli-downloads directory
		if v := strings.TrimSpace(string(v)); validVersion(v) {
			s.Version = v
		}
	}
	for _, o := range oses {
		for _, a := range arches {
			name := "kelso"
			if o == "windows" {
				name = "kelso.exe"
			}
			p := filepath.Join(dir, o+"_"+a, name)
			b, err := readFile(p)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("cli downloads: %w", err)
			}
			sum := sha256.Sum256(b)
			s.Files = append(s.Files, File{OS: o, Arch: a, Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b)),
				URL: Prefix + o + "_" + a + "/" + name, data: b})
		}
	}
	for _, name := range licenceNames {
		b, err := readFile(filepath.Join(dir, "licenses", name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cli downloads: %w", err)
		}
		if s.licences == nil {
			s.licences = map[string][]byte{}
		}
		s.Licences = append(s.Licences, name)
		s.licences[name] = b
	}
	return s, nil
}

func readFile(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	if fi.Size() > maxFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", p, maxFile)
	}
	f, err := os.Open(p) //nolint:gosec // G304: a fixed name under the operator's --cli-downloads directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxFile+1))
}

func validVersion(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	return strings.Trim(v, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-+") == ""
}

// List returns the builds, in a fixed order.
func (s *Set) List() []File {
	if s == nil {
		return nil
	}
	return slices.Clone(s.Files)
}

// SHA256SUMS is the checksums in the format of sha256sum, paths relative to Prefix.
func (s *Set) SHA256SUMS() []byte {
	var b bytes.Buffer
	for _, f := range s.List() {
		fmt.Fprintf(&b, "%s  %s_%s/%s\n", f.SHA256, f.OS, f.Arch, f.Name)
	}
	return b.Bytes()
}

// ServeHTTP serves Prefix + "<os>_<arch>/<name>", Prefix + "licenses/<name>" and Prefix + "SHA256SUMS".
func (s *Set) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, Prefix)
	if rest == "SHA256SUMS" && s != nil && len(s.Files) > 0 {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, "SHA256SUMS", s.mod, bytes.NewReader(s.SHA256SUMS()))
		return
	}
	if s != nil {
		if name, ok := strings.CutPrefix(rest, "licenses/"); ok && s.licences[name] != nil {
			h.Set("Content-Type", "text/plain; charset=utf-8")
			h.Set("Cache-Control", "no-cache")
			http.ServeContent(w, r, name, s.mod, bytes.NewReader(s.licences[name]))
			return
		}
		for _, f := range s.Files {
			if Prefix+rest == f.URL {
				h.Set("Content-Type", "application/octet-stream")
				h.Set("Content-Disposition", `attachment; filename="`+f.Name+`"`)
				h.Set("Cache-Control", "no-cache")
				h.Set("ETag", `"`+f.SHA256+`"`)
				http.ServeContent(w, r, f.Name, s.mod, bytes.NewReader(f.data))
				return
			}
		}
	}
	http.NotFound(w, r)
}
