package opruntime_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/files"
)

// Source and config files are text, so they can be inline. Their extensions name plain text when the service declares
// no type or application/octet-stream, and the source-code types services declare (application/x-python, …) are text.
func TestDownloadInlineSourceFiles(t *testing.T) {
	for _, c := range []struct{ name, typ string }{
		{"main.py", ""}, {"main.py", "application/octet-stream"}, {"main.py", "application/x-python"},
		{"main.go", ""}, {"lib.rs", ""}, {"App.java", ""}, {"a.c", ""}, {"a.h", ""}, {"a.cpp", ""}, {"a.rb", ""},
		{"a.ts", ""}, {"a.sql", ""}, {"a.toml", ""}, {"a.ini", ""}, {"a.xml", ""}, {"a.diff", ""}, {"a.proto", ""},
		{"Main.kt", ""}, {"a.swift", ""}, {"a.cs", ""}, {"a.php", "application/x-httpd-php"},
		{"x.ts", "application/typescript"}, {"notes.txt", "application/octet-stream"},
	} {
		e := newDLEnv(t, dlOpts{sniffer: files.Sniffer{}})
		e.info.Type, e.info.Name = c.typ, c.name
		out, err := e.call(t, context.Background(), dlInput("inline"), "")
		if err != nil {
			t.Fatal(err)
		}
		if out.Content.Deliver != kit.DeliverInline || out.Content.Text != "hello" || out.Content.Class != kit.ClassText {
			t.Errorf("%s (%q): content %+v", c.name, c.typ, out.Content)
		}
	}
	// Still never inline: active content and scripts that run
	for _, c := range []struct{ name, typ string }{{"run.sh", ""}, {"page.html", ""}, {"a.js", ""}, {"a.pyc", ""}} {
		e := newDLEnv(t, dlOpts{sniffer: files.Sniffer{}})
		e.info.Type, e.info.Name = c.typ, c.name
		out, err := e.call(t, context.Background(), dlInput("inline"), "")
		if err != nil {
			t.Fatal(err)
		}
		if out.Content.Deliver == kit.DeliverInline {
			t.Errorf("%s: inline", c.name)
		}
	}
}
