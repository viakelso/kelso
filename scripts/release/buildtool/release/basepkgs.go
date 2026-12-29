package release

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
)

// Limits on reading a base layer for its package records: the files are a few KiB each.
const (
	maxBaseLayerUnpacked = 1 << 30
	maxPackageRecord     = 1 << 20
)

// BasePackages lists the Debian packages installed in the base image for platform (os/arch), as SBOM components:
// it reads the dpkg records in the base's layers (var/lib/dpkg/status, and var/lib/dpkg/status.d/<name> as distroless
// writes them) and the distribution from os-release, so that a scanner reading the image's SBOM sees them
// (pkg:deb/<id>/<name>@<version>?arch=<arch>&distro=<id>-<version_id>). A later layer's record of a package
// replaces an earlier one's. A base without dpkg records gives none.
func BasePackages(base *BaseImage, platform string) ([]Component, error) {
	d, ok := base.Platforms[platform]
	if !ok {
		return nil, fmt.Errorf("base packages: the base image has no %s", platform)
	}
	var m ImageManifest
	if err := strictJSON(base.Blobs[d.Digest], &m); err != nil {
		return nil, fmt.Errorf("base packages: %w", err)
	}
	type pkg struct{ name, version, arch string }
	pkgs := map[string]pkg{}
	osRelease := map[string]string{}
	for _, l := range m.Layers {
		files, err := packageFiles(base.Blobs[l.Digest])
		if err != nil {
			return nil, fmt.Errorf("base packages: layer %s: %w", l.Digest, err)
		}
		for _, name := range slices.Sorted(maps.Keys(files)) {
			data := files[name]
			if name == "etc/os-release" || name == "usr/lib/os-release" {
				maps.Copy(osRelease, parseOSRelease(data))
				continue
			}
			for _, para := range parseControl(data) {
				p := pkg{name: para["Package"], version: para["Version"], arch: para["Architecture"]}
				if p.name == "" || p.version == "" || !validNPM(p.name, p.version) || (p.arch != "" && !reOS.MatchString(p.arch)) {
					return nil, fmt.Errorf("base packages: %s: invalid package record", name)
				}
				if st := para["Status"]; st != "" && !strings.HasSuffix(st, " installed") {
					continue
				}
				pkgs[p.name] = p
			}
		}
	}
	id, ver := osRelease["ID"], osRelease["VERSION_ID"]
	if len(pkgs) > 0 && (id == "" || !reOS.MatchString(id)) {
		return nil, errors.New("base packages: dpkg records but no os-release ID")
	}
	var out []Component
	for _, n := range slices.Sorted(maps.Keys(pkgs)) {
		p := pkgs[n]
		purl := "pkg:deb/" + purlSegment(id) + "/" + purlSegment(p.name) + "@" + purlSegment(p.version)
		var q []string
		if p.arch != "" {
			q = append(q, "arch="+purlSegment(p.arch))
		}
		if ver != "" {
			q = append(q, "distro="+purlSegment(id+"-"+ver))
		}
		if len(q) > 0 {
			purl += "?" + strings.Join(q, "&")
		}
		out = append(out, Component{Type: "library", Name: p.name, Version: p.version, PURL: purl})
	}
	return out, nil
}

// packageFiles reads a gzip layer (untrusted bytes, bounded) and returns the dpkg records and os-release files in it.
func packageFiles(layer []byte) (map[string][]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(layer))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(io.LimitReader(zr, maxBaseLayerUnpacked))
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		want := name == "var/lib/dpkg/status" || name == "etc/os-release" || name == "usr/lib/os-release" ||
			(path.Dir(name) == "var/lib/dpkg/status.d" && !strings.HasSuffix(name, ".md5sums"))
		if !want || h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size > maxPackageRecord {
			return nil, fmt.Errorf("%s is too large", name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxPackageRecord))
		if err != nil {
			return nil, err
		}
		out[name] = data
	}
}

// parseControl reads Debian control paragraphs (Key: value lines; continuation lines start with a space).
func parseControl(data []byte) []map[string]string {
	var out []map[string]string
	cur := map[string]string{}
	last := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), maxPackageRecord)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.TrimSpace(line) == "":
			if len(cur) > 0 {
				out = append(out, cur)
				cur, last = map[string]string{}, ""
			}
		case line[0] == ' ' || line[0] == '\t':
			if last != "" {
				cur[last] += "\n" + strings.TrimSpace(line)
			}
		default:
			k, v, ok := strings.Cut(line, ":")
			if ok {
				last = strings.TrimSpace(k)
				cur[last] = strings.TrimSpace(v)
			}
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// parseOSRelease reads KEY=value lines, values optionally quoted.
func parseOSRelease(data []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		out[k] = strings.Trim(v, `"'`)
	}
	return out
}
