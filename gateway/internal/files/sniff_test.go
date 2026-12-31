package files_test

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/policy"
)

// zipWith builds a zip whose entries are written in order; a name "mimetype" is stored, the rest deflated.
func zipWith(t testing.TB, entries ...[2]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e[0], Method: zip.Deflate}
		if e[0] == "mimetype" {
			h.Method = zip.Store
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// utf16LE encodes s as UTF-16LE with a byte order mark.
func utf16LE(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

func head(b []byte) []byte { return b[:min(len(b), core.FileSniffBytes)] }

func TestSniff(t *testing.T) {
	const ooxml = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	pdf := []byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Length 5 /Filter /FlateDecode >>\nstream\n\x78\x9c\x01\x02\x03endstream\n")
	png := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"), make([]byte, 20)...)
	exe := append([]byte("MZ\x90\x00\x03\x00\x00\x00"), make([]byte, 60)...)
	docx := zipWith(t, [2]string{"[Content_Types].xml", "<Types/>"}, [2]string{"word/document.xml", "<w/>"})
	fakeDocx := zipWith(t, [2]string{"word/document.xml", "<w/>"}, [2]string{"[Content_Types].xml", "<Types/>"})
	odt := zipWith(t, [2]string{"mimetype", "application/vnd.oasis.opendocument.text"}, [2]string{"content.xml", "<x/>"})
	tests := []struct {
		name      string
		declared  string
		body      []byte
		safe      string
		class     core.FileClass
		textLike  bool
		disguised bool
		family    string
	}{
		{"plain text", "text/plain", []byte("hello world\n"), "text/plain", core.FileClassText, true, false, policy.FamilyText},
		{"csv keeps its type", "text/csv; charset=utf-8", []byte("a,b\n1,2\n"), "text/csv", core.FileClassText, true, false, policy.FamilyText},
		{"undeclared text", "", []byte("just words"), "text/plain", core.FileClassText, true, false, policy.FamilyText},
		{"octet-stream counts as undeclared", "application/octet-stream", []byte("just words"), "text/plain", core.FileClassText, true, false, policy.FamilyText},
		{"a pdf declared as text is binary", "text/plain", pdf, "application/pdf", core.FileClassBinary, true, true, policy.FamilyDocuments},
		{"a pdf", "application/pdf", pdf, "application/pdf", core.FileClassBinary, false, false, policy.FamilyDocuments},
		{"text behind a pdf prefix", "text/plain", []byte("%PDF-\nyour code is 123456\n"), "application/pdf", core.FileClassBinary, true, true, policy.FamilyDocuments},
		{"text behind NULs", "", append([]byte{0, 0, 0}, "your code is 123456"...), "application/octet-stream", core.FileClassBinary, true, true, ""},
		{"png", "image/png", png, "image/png", core.FileClassBinary, false, false, policy.FamilyImages},
		{"an executable declared png", "image/png", exe, "application/octet-stream", core.FileClassBinary, false, false, policy.FamilyExecutables},
		{"docx", ooxml, docx, ooxml, core.FileClassBinary, false, false, policy.FamilyDocuments},
		{"docx undeclared", "", docx, "application/octet-stream", core.FileClassBinary, false, false, policy.FamilyDocuments},
		{"a zip declared docx is an archive", ooxml, fakeDocx, "application/octet-stream", core.FileClassBinary, false, false, policy.FamilyArchives},
		{"odt", "", odt, "application/vnd.oasis.opendocument.text", core.FileClassBinary, false, false, policy.FamilyDocuments},
		{"html declared", "text/html", []byte("<p>hi</p>"), "application/octet-stream", core.FileClassText, true, false, policy.FamilyActive},
		{"html sniffed under text", "text/plain", []byte("<!DOCTYPE html><html><body>x</body></html>"), "application/octet-stream", core.FileClassText, true, false, policy.FamilyActive},
		{"svg under png", "image/png", []byte("<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>"), "application/octet-stream", core.FileClassBinary, true, true, policy.FamilyActive},
		{"utf-16 with a bom", "text/plain", utf16LE("hello, code 123456"), "text/plain", core.FileClassText, true, false, policy.FamilyText},
		{"shebang", "text/plain", []byte("#!/bin/sh\nrm -rf /\n"), "application/octet-stream", core.FileClassBinary, true, true, policy.FamilyExecutables},
		{"gzip", "", []byte{0x1F, 0x8B, 8, 0, 0, 0}, "application/octet-stream", core.FileClassBinary, false, false, policy.FamilyArchives},
		{"unknown binary", "", []byte{1, 2, 3, 0, 0xff, 0xfe, 0x80}, "application/octet-stream", core.FileClassBinary, false, false, ""},
		{"declared only, no bytes", "application/pdf", nil, "application/pdf", core.FileClassBinary, false, false, policy.FamilyDocuments},
		{"declared text, no bytes", "text/plain", nil, "text/plain", core.FileClassText, true, false, policy.FamilyText},
		{"nothing at all", "", nil, "application/octet-stream", core.FileClassBinary, false, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := files.Sniff(tc.declared, head(tc.body))
			if s.Safe != tc.safe || s.Class != tc.class || s.TextLike != tc.textLike || s.Disguised != tc.disguised ||
				s.Family != tc.family {
				t.Fatalf("got %+v", s)
			}
			safe, class, tl := files.Sniffer{}.Class(tc.declared, head(tc.body))
			if safe != s.Safe || class != s.Class || tl != s.TextLike {
				t.Fatal("Sniffer.Class disagrees with Sniff")
			}
		})
	}
}

func TestCheckSniffed(t *testing.T) {
	doc := func(src string) policy.FileRules {
		t.Helper()
		d, err := policy.ParseDocument([]byte("version: 1\n" + src))
		if err != nil {
			t.Fatal(err)
		}
		p, err := policy.Compile(d)
		if err != nil {
			t.Fatal(err)
		}
		return p.FileRulesFor(core.ConnectionRef{Label: "c"})
	}
	def := doc("")
	exe := append([]byte("MZ\x90\x00"), make([]byte, 60)...)
	fakeDocx := zipWith(t, [2]string{"a.txt", "x"})
	tests := []struct {
		name     string
		r        policy.FileRules
		declared string
		body     []byte
		ok       bool
	}{
		{"text", def, "text/plain", []byte("hi"), true},
		{"an executable declared as image/png", def, "image/png", exe, false},
		{"a zip declared as docx", def, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", fakeDocx, false},
		{"html refused by default", def, "text/html", []byte("<html></html>"), false},
		{"html allowed as active", doc("files: { types: { allow: [text, active] } }\n"), "text/html", []byte("<html></html>"), true},
		{"nothing known", def, "", []byte{1, 2, 3, 0xff}, false},
		{"a declared text file that sniffs binary under binary: ask", doc("files: { binary: ask }\n"), "text/plain",
			[]byte("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), false},
		{"the same under binary: allow", def, "text/plain", []byte("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), true},
		{"a pdf under binary: ask was asked before the fetch", doc("files: { binary: ask }\n"), "application/pdf",
			[]byte("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := files.CheckSniffed(tc.r, files.Sniff(tc.declared, tc.body))
			if (err == nil) != tc.ok {
				t.Fatalf("err %v, want ok %v", err, tc.ok)
			}
			if err != nil && (kelso.CodeOf(err) != problem.FileTypeRefused || strings.Contains(err.Error(), "docx")) {
				t.Fatalf("refusal %v", err)
			}
		})
	}
}

func TestDecodeText(t *testing.T) {
	tests := map[string]struct {
		in   []byte
		want string
	}{
		"utf-8":           {[]byte("héllo"), "héllo"},
		"utf-8 bom":       {[]byte("\xEF\xBB\xBFhi"), "hi"},
		"invalid utf-8":   {[]byte("a\xffb"), "a�b"},
		"utf-16le":        {utf16LE("code 123456 😀"), "code 123456 😀"},
		"utf-16be":        {[]byte{0xFE, 0xFF, 0, 'h', 0, 'i'}, "hi"},
		"utf-32le":        {[]byte{0xFF, 0xFE, 0, 0, 'h', 0, 0, 0}, "h"},
		"lone surrogate":  {[]byte{0xFF, 0xFE, 'a', 0, 0x00, 0xD8, 'b', 0}, "a�b"},
		"odd utf-16 tail": {[]byte{0xFF, 0xFE, 'a', 0, 'b'}, "a�"},
	}
	for name, tc := range tests {
		if got := files.DecodeText(tc.in); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestPrintableRuns(t *testing.T) {
	b := []byte("\x89PNG\x00\x01tEXtComment\x00your code is 482913\x00\x02")
	b = append(b, []byte{'s', 0, 'e', 0, 'c', 0, 'r', 0, 'e', 0, 't', 0, '-', 0, '9', 0, '9', 0, 0xff, 0xff}...)
	runs := strings.Join(files.PrintableRuns(b), "|")
	if !strings.Contains(runs, "your code is 482913") || !strings.Contains(runs, "secret-99") {
		t.Fatalf("runs %q", runs)
	}
	if len(files.PrintableRuns([]byte("\x00ab\x00cd\x01"))) != 0 {
		t.Fatal("short runs are not reported")
	}
}

// FuzzSniff: no input panics, and the result is consistent: a safe type is always set, text-like files that are
// classed binary are disguised, and active, archive and executable families are never served as themselves.
func FuzzSniff(f *testing.F) {
	f.Add("text/plain", []byte("hello"))
	f.Add("application/pdf", []byte("%PDF-1.7"))
	f.Add("", []byte("PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x08\x00\x00\x00\x08\x00\x00\x00mimetypeapplication/vnd.oasis.opendocument.text"))
	f.Add("image/png", []byte{0xFF, 0xFE, 0x00, 0xD8})
	f.Add("text/html", []byte("<?xml <!-- <svg"))
	f.Fuzz(func(t *testing.T, declared string, body []byte) {
		s := files.Sniff(declared, body)
		if s.Safe == "" || s.Class == "" {
			t.Fatalf("empty result %+v", s)
		}
		if s.Disguised != (s.TextLike && s.Class == core.FileClassBinary) {
			t.Fatalf("disguised %+v", s)
		}
		switch s.Family {
		case policy.FamilyActive, policy.FamilyArchives, policy.FamilyExecutables, policy.FamilyOther, "":
			if s.Safe != "application/octet-stream" {
				t.Fatalf("served as %q: %+v", s.Safe, s)
			}
		}
		_ = files.DecodeText(body)
		_ = files.PrintableRuns(body)
	})
}
