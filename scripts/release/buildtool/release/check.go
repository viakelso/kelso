package release

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// CheckResult is what Check found in one release tree.
type CheckResult struct {
	Manifest *Manifest
	// Problems are failures: a file whose bytes don't match the manifest, a missing file, an image layout that
	// doesn't hold its image. Empty means the tree is what its manifest says.
	Problems []string
	// Unlisted are files in the tree the manifest doesn't name (a signature added later, for example); they are
	// reported, not compared.
	Unlisted []string
}

// Check reads the release tree at dir and checks every artefact against the manifest: each listed file's sha256,
// each OCI layout's content (every blob against its digest, and the image index it holds against the `image` line),
// and SHA256SUMS when present. It returns an error only when the manifest can't be read.
func Check(dir string) (*CheckResult, error) {
	data, err := readLimited(filepath.Join(dir, ManifestName), MaxManifestSize)
	if err != nil {
		return nil, err
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil, err
	}
	r := &CheckResult{Manifest: m}
	if !bytes.Equal(data, m.Marshal()) {
		// The manifest is what gets signed: it must be the one canonical text of its content.
		r.Problems = append(r.Problems, ManifestName+": not in canonical form (line order or grouping)")
	}
	listed := map[string]bool{ManifestName: true, "SHA256SUMS": true}
	checkFile := func(p, want string) {
		listed[p] = true
		got, err := fileSHA256(dir, p)
		switch {
		case err != nil:
			r.Problems = append(r.Problems, fmt.Sprintf("%s: %v", p, err))
		case got != want:
			r.Problems = append(r.Problems, fmt.Sprintf("%s: sha256 %s, the manifest says %s", p, got, want))
		}
	}
	for _, f := range m.Files {
		checkFile(f.Path, f.SHA256)
	}
	for _, f := range m.Archives {
		checkFile(f.Path, f.SHA256)
	}
	for _, s := range m.SBOMs {
		checkFile(s.Path, s.SHA256)
	}
	for _, p := range m.Provenance {
		checkFile(p.Path, p.SHA256)
	}
	images := map[string]Image{}
	for _, i := range m.Images {
		images[i.Name] = i
	}
	layouts := map[string]bool{}
	for _, o := range m.OCI {
		checkFile(o.Path, o.SHA256)
		layouts[o.Name] = true
		img, ok := images[o.Name]
		if !ok {
			r.Problems = append(r.Problems, fmt.Sprintf("%s: no image line for %s", o.Path, o.Name))
			continue
		}
		f, err := openRegular(dir, o.Path)
		if err != nil {
			continue // reported by checkFile
		}
		d, err := CheckLayout(f)
		f.Close()
		switch {
		case err != nil:
			r.Problems = append(r.Problems, fmt.Sprintf("%s: %v", o.Path, err))
		case d != img.Digest:
			r.Problems = append(r.Problems, fmt.Sprintf("%s: holds image index %s, the manifest says %s", o.Path, d, img.Digest))
		}
	}
	for _, i := range m.Images {
		if !layouts[i.Name] {
			r.Problems = append(r.Problems, fmt.Sprintf("image %s: no OCI layout in the release", i.Name))
		}
	}
	r.Problems = append(r.Problems, checkSums(dir, listed)...)
	files, err := treeFiles(dir)
	if err != nil {
		r.Problems = append(r.Problems, err.Error())
	}
	for _, f := range files {
		if !listed[f] {
			r.Unlisted = append(r.Unlisted, f)
		}
	}
	return r, nil
}

// checkSums checks SHA256SUMS, if the tree has one: every line's file matches, and every listed artefact is in it.
func checkSums(dir string, listed map[string]bool) []string {
	f, err := openRegular(dir, "SHA256SUMS")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return []string{"SHA256SUMS: " + err.Error()}
	}
	defer f.Close()
	var problems []string
	inSums := map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(f, MaxManifestSize))
	for sc.Scan() {
		sum, p, ok := strings.Cut(sc.Text(), "  ")
		if !ok || !reHex.MatchString(sum) || !ValidPath(p) {
			problems = append(problems, "SHA256SUMS: malformed line")
			continue
		}
		inSums[p] = true
		got, err := fileSHA256(dir, p)
		if err != nil {
			problems = append(problems, fmt.Sprintf("SHA256SUMS: %s: %v", p, err))
		} else if got != sum {
			problems = append(problems, fmt.Sprintf("SHA256SUMS: %s: sha256 %s, SHA256SUMS says %s", p, got, sum))
		}
	}
	for _, p := range slices.Sorted(maps.Keys(listed)) {
		if p != "SHA256SUMS" && !inSums[p] {
			problems = append(problems, fmt.Sprintf("SHA256SUMS: does not list %s", p))
		}
	}
	return problems
}

// Comparison is what Compare found.
type Comparison struct {
	// Equal lists every digest both trees agree on, as "<key> <digest>".
	Equal []string
	// Differences lists every digest that differs or is missing on one side, and every problem Check found in
	// either tree. Empty means the trees are the same release.
	Differences []string
	// Unlisted are files outside the manifests, per tree, not compared.
	Unlisted []string
}

// Compare checks both release trees (Check) and compares their manifests entry by entry: the header (version,
// source, epoch, builder) and every artefact line with all its fields (name, os, arch, format, subject, digest and
// path), then the canonical manifests as a whole.
func Compare(refDir, newDir string) (*Comparison, error) {
	a, err := Check(refDir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", refDir, err)
	}
	b, err := Check(newDir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", newDir, err)
	}
	c := &Comparison{}
	for _, p := range a.Problems {
		c.Differences = append(c.Differences, "reference: "+p)
	}
	for _, p := range b.Problems {
		c.Differences = append(c.Differences, "rebuilt: "+p)
	}
	for _, u := range a.Unlisted {
		c.Unlisted = append(c.Unlisted, "reference: "+u)
	}
	for _, u := range b.Unlisted {
		c.Unlisted = append(c.Unlisted, "rebuilt: "+u)
	}
	hdr := func(m *Manifest) map[string]string {
		return map[string]string{"version": m.Version, "source": m.Source.URI + " " + m.Source.Commit,
			"epoch": fmt.Sprint(m.Epoch), "builder": m.Builder}
	}
	ha, hb := hdr(a.Manifest), hdr(b.Manifest)
	for _, k := range []string{"version", "source", "epoch", "builder"} {
		if ha[k] != hb[k] {
			c.Differences = append(c.Differences, fmt.Sprintf("%s: reference %s, rebuilt %s", k, ha[k], hb[k]))
		}
	}
	da, db := map[string]Digest{}, map[string]Digest{}
	for _, d := range a.Manifest.Digests() {
		da[d.Key] = d
	}
	for _, d := range b.Manifest.Digests() {
		db[d.Key] = d
	}
	keys := slices.Sorted(maps.Keys(da))
	for k := range db {
		if _, ok := da[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		x, inA := da[k]
		y, inB := db[k]
		switch {
		case !inB:
			c.Differences = append(c.Differences, fmt.Sprintf("%s: only in the reference", k))
		case !inA:
			c.Differences = append(c.Differences, fmt.Sprintf("%s: only in the rebuild", k))
		case x.Line != y.Line:
			c.Differences = append(c.Differences, fmt.Sprintf("%s: reference %q, rebuilt %q", k, x.Line, y.Line))
		default:
			c.Equal = append(c.Equal, k+" "+x.Digest)
		}
	}
	// Every field is significant, and so is the manifest as a whole: the canonical forms must be byte-equal (this
	// also catches anything the entry comparison above might not name).
	if len(c.Differences) == 0 && !bytes.Equal(a.Manifest.Marshal(), b.Manifest.Marshal()) {
		c.Differences = append(c.Differences, "kelso-release.txt: the canonical manifests differ")
	}
	return c, nil
}

// openRegular opens rel under dir, refusing a path that leaves dir, a symlink or anything but a regular file.
func openRegular(dir, rel string) (*os.File, error) {
	if !ValidPath(rel) {
		return nil, fmt.Errorf("invalid path")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	return root.Open(rel)
}

func fileSHA256(dir, rel string) (string, error) {
	f, err := openRegular(dir, rel)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("missing")
		}
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readLimited(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p) //nolint:gosec // G304: the operator names the release tree to read
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is too large", p)
	}
	return data, nil
}
