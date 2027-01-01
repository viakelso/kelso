package kit_test

import (
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// A link is read from its text, so a path that a browser would open as another one must be told from a plain one.
func TestLinkPathMoves(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{
		"acme/app/pull/7":     false,
		"acme/app/":           false,
		"acme/.github/pull/7": false,
		"acme/a..b":           false,
		"acme/../other":       true,
		"acme/./app":          true,
		"acme/%2e%2E/other":   true,
		"acme/.%2e/other":     true,
		"acme//app":           true,
		"/acme/app":           true,
		`acme\..\app/pull/7`:  true,
		"acme/ap\tp":          true,
		"acme/app\n/pull/7":   true,
		"":                    true,
	} {
		if got := kit.LinkPathMoves(path); got != want {
			t.Errorf("LinkPathMoves(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestPastedLink(t *testing.T) {
	t.Parallel()
	const link = "https://example.com/a"
	for in, want := range map[string]string{
		link: link, " " + link + "\n": link, "<" + link + ">": link, "\t<" + link + "> ": link, "<" + link + ">.": link,
		"<" + link + "|a | name>": link, link + "|a": link + "|a",
		link + "?x=1&amp;y=2&amp;z=3": link + "?x=1&y=2&z=3", link + "&amp;b": link + "&amp;b",
	} {
		if got := kit.PastedLink(in); got != want {
			t.Errorf("PastedLink(%q) = %q, want %q", in, got, want)
		}
	}
}

// What a sentence puts behind a link is cut, and nothing that a browser would read as a step to another path.
func TestCutLinkEnd(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"a/b": "a/b", "a/b.": "a/b", "a/b).": "a/b", "a/b]": "a/b", "a/b...": "a/b",
		"a/b/": "a/b/", "a/b/.": "a/b/.", "a/b/..": "a/b/..", "a/b/..)": "a/b/..)", `a/b\..`: `a/b\..`, "a/b/%2e.": "a/b/%2e", "...": "...", "": "",
	} {
		if got := kit.CutLinkEnd(in); got != want {
			t.Errorf("CutLinkEnd(%q) = %q, want %q", in, got, want)
		}
	}
}
