package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"slices"
	"testing"
	"time"
)

func gunzipForTest(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

type tarItem struct {
	Name     string
	Typeflag byte
	Mode     int64
	Uid, Gid int
	Uname    string
	ModTime  time.Time
	Data     string
}

func readTar(t *testing.T, b []byte) []tarItem {
	t.Helper()
	var out []tarItem
	tr := tar.NewReader(bytes.NewReader(b))
	for {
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
		out = append(out, tarItem{h.Name, h.Typeflag, h.Mode, h.Uid, h.Gid, h.Uname, h.ModTime, string(data)})
	}
}

func TestWriteTarIsDeterministic(t *testing.T) {
	mtime := time.Date(2026, 12, 6, 10, 0, 0, 0, time.FixedZone("x", 3*3600+1800))
	entries := []Entry{
		{Name: "kelso/bin/kelso", Mode: 0o755, Data: []byte("binary")},
		{Name: "kelso/LICENSE", Mode: 0o644, Data: []byte("license")},
		{Name: "kelso-extra", Mode: 0o600, Data: nil},
	}
	var a, b bytes.Buffer
	if err := WriteTar(&a, entries, mtime); err != nil {
		t.Fatal(err)
	}
	rev := slices.Clone(entries)
	slices.Reverse(rev)
	// The same instant in another zone, with a sub-second part that is dropped.
	if err := WriteTar(&b, rev, mtime.In(time.UTC).Add(400*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("tar bytes depend on entry order or time zone")
	}
	items := readTar(t, a.Bytes())
	var names []string
	for _, it := range items {
		names = append(names, it.Name)
		if it.Uid != 0 || it.Gid != 0 || it.Uname != "" || !it.ModTime.Equal(mtime.Truncate(time.Second)) {
			t.Fatalf("%s: owner or time not normalised: %+v", it.Name, it)
		}
	}
	want := []string{"kelso-extra", "kelso/", "kelso/LICENSE", "kelso/bin/", "kelso/bin/kelso"}
	if !slices.Equal(names, want) {
		t.Fatalf("names %q, want %q", names, want)
	}
	if items[1].Typeflag != tar.TypeDir || items[1].Mode != 0o755 || items[4].Mode != 0o755 || items[0].Mode != 0o600 {
		t.Fatalf("modes or types: %+v", items)
	}
}

func TestWriteTarRefuses(t *testing.T) {
	for name, entries := range map[string][]Entry{
		"absolute":        {{Name: "/etc/passwd", Mode: 0o644}},
		"dotdot":          {{Name: "a/../b", Mode: 0o644}},
		"twice":           {{Name: "a", Mode: 0o644}, {Name: "a", Mode: 0o644}},
		"file is dir":     {{Name: "a", Mode: 0o644}, {Name: "a/b", Mode: 0o644}},
		"setuid":          {{Name: "a", Mode: 0o4755}},
		"empty name":      {{Name: "", Mode: 0o644}},
		"trailing slash":  {{Name: "a/", Mode: 0o644}},
		"name with space": {{Name: "a b", Mode: 0o644}},
	} {
		if err := WriteTar(io.Discard, entries, time.Unix(0, 0)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGzipIsDeterministic(t *testing.T) {
	data := bytes.Repeat([]byte("kelso "), 10000)
	a, err := Gzip(data)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Gzip(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("gzip output differs")
	}
	zr, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	if zr.Name != "" || !zr.ModTime.IsZero() || zr.OS != 255 {
		t.Fatalf("gzip header carries host details: %+v", zr.Header)
	}
	back, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(back, data) {
		t.Fatal("gzip round trip failed")
	}
}

// FuzzTarDeterministic: for any set of entries WriteTar accepts, the output doesn't depend on their order, and it
// reads back as exactly those files.
func FuzzTarDeterministic(f *testing.F) {
	f.Add("a/b", "c", []byte("x"), []byte("y"), uint16(0o644), uint16(0o755))
	f.Add("z", "a/z", []byte{}, []byte{0}, uint16(0o600), uint16(0o400))
	f.Fuzz(func(t *testing.T, n1, n2 string, d1, d2 []byte, m1, m2 uint16) {
		entries := []Entry{{Name: n1, Mode: int64(m1 & 0o777), Data: d1}, {Name: n2, Mode: int64(m2 & 0o777), Data: d2}}
		var a, b bytes.Buffer
		errA := WriteTar(&a, entries, time.Unix(1765000000, 0))
		errB := WriteTar(&b, []Entry{entries[1], entries[0]}, time.Unix(1765000000, 0))
		if (errA == nil) != (errB == nil) {
			t.Fatalf("order changes acceptance: %v / %v", errA, errB)
		}
		if errA != nil {
			return
		}
		if !bytes.Equal(a.Bytes(), b.Bytes()) {
			t.Fatal("order changes the bytes")
		}
		got := map[string]string{}
		for _, it := range readTar(t, a.Bytes()) {
			if it.Typeflag == tar.TypeReg {
				got[it.Name] = it.Data
			}
		}
		if len(got) != 2 || got[n1] != string(d1) || got[n2] != string(d2) {
			t.Fatalf("read back %q", got)
		}
	})
}
