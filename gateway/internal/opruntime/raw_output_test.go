package opruntime_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
)

// TestRawOutputText: a text body comes back as text whatever its media type (GitHub's application/vnd.github.raw is a
// file's text); JSON as its value; a binary body only sets bytes.
func TestRawOutputText(t *testing.T) {
	resp := func(ct string, body []byte) *kit.Response {
		return &kit.Response{Status: 200, Header: http.Header{"Content-Type": {ct}}, Body: body}
	}
	if o := opruntime.RawOutput(resp("application/vnd.github.raw", []byte("# README\n\nhello\n"))); o.Body != "# README\n\nhello\n" || o.Bytes != nil {
		t.Fatalf("vendor text: %+v", o)
	}
	if o := opruntime.RawOutput(resp("application/json", []byte(`{"a":1}`))); string(o.Body.(json.RawMessage)) != `{"a":1}` {
		t.Fatalf("json: %+v", o)
	}
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	if o := opruntime.RawOutput(resp("image/png", png)); o.Body != nil || o.Bytes == nil || *o.Bytes != len(png) {
		t.Fatalf("binary: %+v", o)
	}
	if o := opruntime.RawOutput(resp("text/plain", []byte("a\x00b"))); o.Body != nil || o.Bytes == nil {
		t.Fatalf("a NUL is binary: %+v", o)
	}
}

// TestRawCheckBinary: a binary raw body goes out only under the files rules: the allowlist after the sniff,
// max_bytes, and files.binary allow (ask can't be asked once the body is fetched), and only when its printable runs
// hold no secret; a body that decodes as text under the sniff is text, to be screened.
func TestRawCheckBinary(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), make([]byte, 32)...)
	con := core.ConnectionRef{Label: "work-github"}
	check := func(src string, body []byte) (string, bool, error) {
		return filesPolicy(t, src).CheckBinary(context.Background(), "wsp_a", con, "image/png", body)
	}
	if _, isText, err := check("files: { types: { allow: [images] } }", png); err != nil || isText {
		t.Fatalf("allowed: %v %v", isText, err)
	}
	for src, want := range map[string]problem.Code{
		"files: { types: { allow: [images] }, binary: deny }": problem.FileTypeRefused,
		"files: { types: { allow: [images] }, binary: ask }":  problem.FileTypeRefused,
		"files: { types: { allow: [images] }, max_bytes: 8 }": problem.FileTooLarge,
		"files: { types: { allow: [text] } }":                 problem.FileTypeRefused,
	} {
		if _, _, err := check(src, png); kelso.CodeOf(err) != want {
			t.Errorf("%s: %v, want %s", src, err, want)
		}
	}
	// A secret in the printable runs of an allowed binary body withholds it (25 Binary files).
	secret := append(append(slices.Clone(png), []byte("token ghp_abcdefghijklmnopqrstuvwxyz0123456789 ")...), 0, 1, 2)
	if _, _, err := check("files: { types: { allow: [images] } }", secret); kelso.CodeOf(err) != problem.WithheldByFilter {
		t.Fatalf("secret in a binary body: %v", err)
	}
	// Text the UTF-8 check calls binary decodes as text under the sniff, whatever the rules: UTF-16 with its mark,
	// text after leading NULs, text with an escape character.
	utf16 := []byte{0xFF, 0xFE}
	for _, r := range "code is 482913" {
		utf16 = append(utf16, byte(r), 0)
	}
	for name, c := range map[string]struct {
		body []byte
		want string
	}{
		"utf-16":    {utf16, "code is 482913"},
		"nul magic": {[]byte("\x00\x00code is 482913"), "code is 482913"},
		"escape":    {[]byte("code is \x1b[1m482913"), "code is \x1b[1m482913"},
	} {
		text, isText, err := check("files: { types: { allow: [images] }, binary: deny }", c.body)
		if err != nil || !isText || !strings.Contains(text, c.want) {
			t.Errorf("%s: %q %v %v", name, text, isText, err)
		}
	}
}
