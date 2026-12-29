package view

import (
	"context"
	"strings"
	"testing"
)

func TestContext(t *testing.T) {
	if _, ok := FromContext(context.Background()); ok {
		t.Fatal("a context without a view has one")
	}
	ctx := NewContext(context.Background(), View{Profile: "home", Services: []string{}})
	v, ok := FromContext(ctx)
	if !ok || v.Profile != "home" || v.Services == nil || len(v.Services) != 0 {
		t.Fatalf("view %+v %v", v, ok)
	}
}

func TestParse(t *testing.T) {
	if _, ok, err := Parse(nil); ok || err != nil {
		t.Fatalf("no header: %v %v", ok, err)
	}
	h, err := View{Profile: "home", Note: "a\u202eb\x00c\n\td\u200b " + strings.Repeat("é", 400)}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	v, ok, err := Parse([]string{h})
	if !ok || err != nil || v.Profile != "home" || !strings.HasPrefix(v.Note, "abc d éé") {
		t.Fatalf("%+v %v %v", v, ok, err)
	}
	if _, _, err := Parse([]string{h, h}); err == nil {
		t.Fatal("two headers")
	}
	if _, _, err := Parse([]string{strings.Repeat("A", 4097)}); err == nil {
		t.Fatal("over 4 KiB")
	}
}

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "",
		"  plain  text ":          "plain text",
		"bidi\u202eover\u2066ide": "bidioveride",
		"zero\u200bwidth\ufeff":   "zerowidth",
		"ctl\x07\x1b[31m":         "ctl[31m",
		"line\nbreaks\r\nhere":    "line breaks here",
		"private\ue000use":        "privateuse",
		"bad\xffutf8":             "badutf8",
	} {
		if got := CleanText(in, 30); got != want {
			t.Errorf("CleanText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := CleanText(strings.Repeat("x", 12), 10); got != strings.Repeat("x", 10)+"…" {
		t.Errorf("cut: %q", got)
	}
}
