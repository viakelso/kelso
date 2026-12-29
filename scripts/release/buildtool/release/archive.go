package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"
)

// Entry is one regular file in an archive.
type Entry struct {
	Name string // slash-separated, relative; parent directories are added
	Mode int64  // permission bits only
	Data []byte
}

// WriteTar writes entries as a deterministic tar: sorted by name, every parent directory listed once before its
// contents (mode 0755), owner and group 0 with no names, every time set to mtime, the ustar format. The bytes depend
// only on the entries and mtime: not on the order given, the umask, the user, the time zone or the host.
func WriteTar(w io.Writer, entries []Entry, mtime time.Time) error {
	mtime = mtime.UTC().Truncate(time.Second)
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	files := map[string]bool{}
	dirs := map[string]bool{}
	for _, e := range sorted {
		if !ValidPath(e.Name) {
			return fmt.Errorf("archive: invalid entry name %q", e.Name)
		}
		if files[e.Name] {
			return fmt.Errorf("archive: entry %q given twice", e.Name)
		}
		if e.Mode&^0o777 != 0 {
			return fmt.Errorf("archive: entry %q: mode %o has bits beyond the permissions", e.Name, e.Mode)
		}
		files[e.Name] = true
		for d := path.Dir(e.Name); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	for d := range dirs {
		if files[d] {
			return fmt.Errorf("archive: %q is both a file and a directory", d)
		}
	}
	// Directories and files in one sorted order, a directory (name + "/") before what it holds.
	type item struct {
		name string
		e    *Entry
	}
	var items []item
	for d := range dirs {
		items = append(items, item{name: d + "/"})
	}
	for i := range sorted {
		items = append(items, item{name: sorted[i].Name, e: &sorted[i]})
	}
	slices.SortFunc(items, func(a, b item) int { return strings.Compare(a.name, b.name) })

	tw := tar.NewWriter(w)
	for _, it := range items {
		h := &tar.Header{
			Name:    it.name,
			ModTime: mtime,
			Format:  tar.FormatUSTAR,
		}
		if it.e == nil {
			h.Typeflag = tar.TypeDir
			h.Mode = 0o755
		} else {
			h.Typeflag = tar.TypeReg
			h.Mode = it.e.Mode
			h.Size = int64(len(it.e.Data))
		}
		if err := tw.WriteHeader(h); err != nil {
			return fmt.Errorf("archive: %s: %w", it.name, err)
		}
		if it.e != nil {
			if _, err := tw.Write(it.e.Data); err != nil {
				return fmt.Errorf("archive: %s: %w", it.name, err)
			}
		}
	}
	return tw.Close()
}

// Gzip compresses data deterministically: no name, no time and no OS in the header, best compression. The output
// depends only on data and the Go toolchain's compress/flate, which the release build pins.
func Gzip(data []byte) ([]byte, error) {
	var b bytes.Buffer
	zw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	zw.OS = 255 // unknown, rather than the building host's
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// TarGz is WriteTar compressed with Gzip.
func TarGz(entries []Entry, mtime time.Time) ([]byte, error) {
	var b bytes.Buffer
	if err := WriteTar(&b, entries, mtime); err != nil {
		return nil, err
	}
	return Gzip(b.Bytes())
}
