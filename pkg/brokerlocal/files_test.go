package brokerlocal

import (
	"bytes"
	"errors"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

func u64p(v uint64) *uint64 { return &v }

func filesCeiling(level string, maxb *uint64, hosts ...FenceEntry) Ceiling {
	c := DefaultCreationCap()
	c.Files, c.MaxFileBytes = level, maxb
	if len(hosts) > 0 {
		c.FileHosts = hosts
	}
	return c
}

func TestFilesValidate(t *testing.T) {
	ok := []Ceiling{
		DefaultCreationCap(),
		filesCeiling(TierRead, u64p(25<<20)),
		filesCeiling(TierAllow, u64p(MaxFileBytes), entry("objects.example", "/bucket/")),
		filesCeiling(TierDeny, u64p(0)),
	}
	for i, c := range ok {
		if err := ValidateCeiling(c); err != nil {
			t.Errorf("ok %d: %v", i, err)
		}
	}
	many := make([]FenceEntry, MaxFileHosts+1)
	for i := range many {
		many[i] = entry("objects.example", "/b"+string(rune('a'+i))+"/")
	}
	for name, c := range map[string]Ceiling{
		"unknown level":   filesCeiling("write", nil),
		"over 100 MiB":    filesCeiling(TierRead, u64p(MaxFileBytes+1)),
		"empty hosts":     func() Ceiling { c := filesCeiling(TierRead, nil); c.FileHosts = []FenceEntry{}; return c }(),
		"http host":       filesCeiling(TierRead, nil, FenceEntry{Scheme: "http", Host: "objects.example", PathPrefix: "/"}),
		"upper case host": filesCeiling(TierRead, nil, entry("Objects.example", "/")),
		"duplicate host":  filesCeiling(TierRead, nil, entry("objects.example", "/"), entry("objects.example", "/")),
		"too many hosts":  filesCeiling(TierRead, nil, many...),
	} {
		var oe *ObjectError
		if err := ValidateCeiling(c); !errors.As(err, &oe) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestFilesAbsentEncodesAsBefore: a ceiling without the file fields encodes exactly as before file support, so record
// digests don't change, and a decoded pre-files record allows downloads (absent files is read: a download is a
// read) up to the manifest's max_bytes.
func TestFilesAbsentEncodesAsBefore(t *testing.T) {
	r := baseRecord()
	b, err := dcbor.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"files", "max_file_bytes", "file_hosts"} {
		if bytes.Contains(b, []byte(k)) {
			t.Errorf("a pre-files record encodes %q", k)
		}
	}
	got, err := DecodeRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	if !FilesAllowRead(got.Ceiling) || FilesLevel(got.Ceiling) != TierRead || EffectiveFileBytes(got.Ceiling, 25<<20) != 25<<20 {
		t.Fatal("a pre-files record doesn't allow downloads")
	}
	if FilesLevel(got.Ceiling) == TierAllow {
		t.Fatal("a pre-files record allows uploads")
	}
	r.Ceiling = filesCeiling(TierRead, u64p(1<<20), entry("objects.example", "/b/"))
	b, err = dcbor.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err = DecodeRecord(b)
	if err != nil || got.Ceiling.Files != TierRead || *got.Ceiling.MaxFileBytes != 1<<20 || len(got.Ceiling.FileHosts) != 1 {
		t.Fatalf("round trip: %+v %v", got.Ceiling, err)
	}
}

func TestEffectiveFileBytesAndCheckFileStep(t *testing.T) {
	const m25 = 25 << 20
	for _, c := range []struct {
		name string
		c    Ceiling
		man  uint64
		want uint64
	}{
		{"absent files", DefaultCreationCap(), m25, m25},
		{"deny", filesCeiling(TierDeny, nil), m25, 0},
		{"read, manifest default", filesCeiling(TierRead, nil), m25, m25},
		{"read, lower", filesCeiling(TierRead, u64p(1<<20)), m25, 1 << 20},
		{"read, above manifest", filesCeiling(TierRead, u64p(50<<20)), 20 << 20, 20 << 20},
		{"manifest above 100 MiB", filesCeiling(TierAllow, nil), 200 << 20, MaxFileBytes},
	} {
		if got := EffectiveFileBytes(c.c, c.man); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	c := filesCeiling(TierRead, u64p(1<<20))
	if err := CheckFileStep(c, m25, 2, 1<<20, 2); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"files deny":      CheckFileStep(filesCeiling(TierDeny, nil), m25, 2, 1, 0),
		"maxb over":       CheckFileStep(c, m25, 2, 1<<20+1, 0),
		"redir over":      CheckFileStep(c, m25, 2, 1, 3),
		"negative hops":   CheckFileStep(c, m25, -1, 1, 0),
		"path credential": CheckFileStep(c, m25, 0, 1, 1),
	} {
		if err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
}

func TestFilesNarrowing(t *testing.T) {
	h := entry("objects.example", "/bucket/")
	sub := entry("objects.example", "/bucket/a/")
	other := entry("other.example", "/")
	prev := filesCeiling(TierRead, u64p(10<<20), h)
	for _, c := range []struct {
		name  string
		next  Ceiling
		ok    bool
		field string
	}{
		{"same", filesCeiling(TierRead, u64p(10<<20), h), true, ""},
		{"files to deny", filesCeiling(TierDeny, u64p(10<<20), h), true, ""},
		{"files absent", filesCeiling("", u64p(10<<20), h), true, ""},
		{"files to allow", filesCeiling(TierAllow, u64p(10<<20), h), false, "files"},
		{"smaller cap", filesCeiling(TierRead, u64p(1), h), true, ""},
		{"larger cap", filesCeiling(TierRead, u64p(10<<20+1), h), false, "max_file_bytes"},
		{"cap removed", filesCeiling(TierRead, nil, h), false, "max_file_bytes"},
		{"hosts removed", filesCeiling(TierRead, u64p(10<<20)), true, ""},
		{"host narrowed", filesCeiling(TierRead, u64p(10<<20), sub), true, ""},
		{"host added", filesCeiling(TierRead, u64p(10<<20), h, other), false, "file_hosts"},
	} {
		ok, f := CeilingNarrowing(prev, c.next)
		if ok != c.ok || (!ok && f != c.field) {
			t.Errorf("%s: %v %q", c.name, ok, f)
		}
	}
	// Files off: max_file_bytes is ignored, file_hosts are not.
	off := filesCeiling(TierDeny, u64p(1), h)
	for name, next := range map[string]Ceiling{
		"off, cap removed": filesCeiling(TierDeny, nil, h), "off, larger cap": filesCeiling(TierDeny, u64p(MaxFileBytes), h),
	} {
		if ok, f := CeilingNarrowing(off, next); !ok {
			t.Errorf("%s: %q", name, f)
		}
	}
	if ok, f := CeilingNarrowing(off, filesCeiling(TierDeny, nil, h, other)); ok || f != "file_hosts" {
		t.Errorf("off, host added: %v %q", ok, f)
	}
	if ok, f := CeilingNarrowing(prev, filesCeiling(TierDeny, nil, h)); !ok {
		t.Errorf("turning files off and dropping the cap: %q", f)
	}
	// From absent (read): read and deny are narrowing, allow (uploads) a widening; from deny, absent widens.
	if ok, f := CeilingNarrowing(DefaultCreationCap(), filesCeiling(TierRead, nil)); !ok {
		t.Errorf("read after absent: %q", f)
	}
	if ok, f := CeilingNarrowing(DefaultCreationCap(), filesCeiling(TierDeny, nil)); !ok {
		t.Errorf("turning downloads off over the tunnel: %q", f)
	}
	if ok, f := CeilingNarrowing(DefaultCreationCap(), filesCeiling(TierAllow, nil)); ok || f != "files" {
		t.Errorf("enabling uploads over the tunnel: %v %q", ok, f)
	}
	if ok, f := CeilingNarrowing(filesCeiling(TierDeny, nil), DefaultCreationCap()); ok || f != "files" {
		t.Errorf("turning downloads back on over the tunnel: %v %q", ok, f)
	}
	if ok, _ := CeilingNarrowing(DefaultCreationCap(), filesCeiling("", u64p(1))); !ok {
		t.Error("a cap after absent is not narrowing")
	}
	if ok, f := CeilingNarrowing(DefaultCreationCap(), filesCeiling("", nil, h)); ok || f != "file_hosts" {
		t.Errorf("adding a file host over the tunnel: %v %q", ok, f)
	}
}

func TestClipFiles(t *testing.T) {
	h := entry("objects.example", "/bucket/")
	other := entry("other.example", "/")
	limit := filesCeiling(TierRead, u64p(25<<20), h)
	out, err := ClipCeiling(filesCeiling(TierAllow, u64p(50<<20), h, other), limit)
	if err != nil {
		t.Fatal(err)
	}
	if out.Files != TierRead || *out.MaxFileBytes != 25<<20 || len(out.FileHosts) != 1 || out.FileHosts[0].Host != h.Host {
		t.Fatalf("clip = %+v", out)
	}
	// A proposal without files stays without files (absent, read), and takes the cap's byte cap.
	out, err = ClipCeiling(DefaultCreationCap(), limit)
	if err != nil || out.Files != "" || out.FileHosts != nil || out.MaxFileBytes == nil || *out.MaxFileBytes != 25<<20 {
		t.Fatalf("clip of a pre-files proposal = %+v %v", out, err)
	}
	// Files off: the proposal's max_file_bytes is kept, never clipped or filled from the cap, and a CREATE with
	// files off under the cap comes back unchanged.
	r0 := baseRecord()
	r0.Ceiling = filesCeiling(TierDeny, nil)
	if got, changed, err := Clip(r0, limit); err != nil || changed || got.Ceiling.MaxFileBytes != nil {
		t.Fatalf("Clip of a files-off CREATE = %+v changed %v %v", got.Ceiling, changed, err)
	}
	out, err = ClipCeiling(filesCeiling(TierDeny, u64p(50<<20)), limit)
	if err != nil || out.MaxFileBytes == nil || *out.MaxFileBytes != 50<<20 {
		t.Fatalf("clip of a files-off proposal with a cap = %+v %v", out, err)
	}
	if WithinCap(limit, DefaultCreationCap()) || !WithinCap(limit, filesCeiling(TierDeny, u64p(MaxFileBytes))) ||
		WithinCap(limit, filesCeiling(TierRead, nil)) || !WithinCap(limit, filesCeiling(TierRead, u64p(1))) {
		t.Fatal("WithinCap")
	}
	// A pre-files cap (no files: read) keeps a proposal's downloads, drops its file hosts and its uploads.
	out, err = ClipCeiling(filesCeiling(TierAllow, nil, h), DefaultCreationCap())
	if err != nil || FilesLevel(out) != TierRead || out.FileHosts != nil {
		t.Fatalf("clip under a pre-files cap = %+v %v", out, err)
	}
	// Clip reports a change of a file field.
	r := baseRecord()
	r.Ceiling = filesCeiling(TierAllow, nil)
	if _, changed, err := Clip(r, limit); err != nil || !changed {
		t.Fatalf("Clip changed = %v, %v", changed, err)
	}
	r.Ceiling = filesCeiling(TierRead, u64p(25<<20), h)
	if _, changed, err := Clip(r, limit); err != nil || changed {
		t.Fatalf("Clip of an equal ceiling changed = %v, %v", changed, err)
	}
}

var fileHostUniverse = []FenceEntry{entry("objects.example", "/"), entry("objects.example", "/bucket/"),
	entry("objects.example", "/bucket/a/"), entry("other.example", "/")}

func genFilesCeiling(t *rapid.T, label string) Ceiling {
	c := genCeiling(t, label)
	c.Files = rapid.SampledFrom([]string{"", TierDeny, TierRead, TierAllow}).Draw(t, label+".files")
	if rapid.Bool().Draw(t, label+".hasMax") {
		c.MaxFileBytes = u64p(rapid.Uint64Range(0, MaxFileBytes).Draw(t, label+".max"))
	}
	if rapid.Bool().Draw(t, label+".hasHosts") {
		c.FileHosts = rapid.SliceOfNDistinct(rapid.SampledFrom(fileHostUniverse), 1, 3,
			func(e FenceEntry) string { return e.Host + e.PathPrefix }).Draw(t, label+".hosts")
	}
	return c
}

// Property: clipping narrows both inputs, file fields included; narrowing is transitive on file fields; the
// effective cap never grows along a narrowing.
func TestPropertyFiles(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		p, c := genFilesCeiling(t, "p"), genFilesCeiling(t, "cap")
		out, err := ClipCeiling(p, c)
		if err != nil {
			if errors.Is(err, ErrNoCommonRoot) {
				return
			}
			t.Fatal(err)
		}
		for name, in := range map[string]Ceiling{"proposal": p, "cap": c} {
			if ok, f := filesNarrowing(in, out); !ok {
				t.Fatalf("clip widens the %s at %s: %+v -> %+v", name, f, in, out)
			}
		}
		man := rapid.Uint64Range(0, 2*MaxFileBytes).Draw(t, "manifest")
		if EffectiveFileBytes(out, man) > min(EffectiveFileBytes(p, man), EffectiveFileBytes(c, man)) {
			t.Fatalf("clip raises the effective cap")
		}
		a, b, d := genFilesCeiling(t, "a"), genFilesCeiling(t, "b"), genFilesCeiling(t, "d")
		ab, _ := filesNarrowing(a, b)
		bd, _ := filesNarrowing(b, d)
		ad, _ := filesNarrowing(a, d)
		if ab && bd && !ad {
			t.Fatalf("narrowing not transitive")
		}
		if ab && EffectiveFileBytes(b, man) > EffectiveFileBytes(a, man) {
			t.Fatalf("narrowing raises the effective cap: %+v -> %+v", a, b)
		}
	})
}
