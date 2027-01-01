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
	for _, in := range []string{link, " " + link + "\n", "<" + link + ">", "\t<" + link + "> "} {
		if got := kit.PastedLink(in); got != link {
			t.Errorf("PastedLink(%q) = %q", in, got)
		}
	}
}
