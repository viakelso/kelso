package filter_test

import (
	"testing"

	"viakelso.com/kelso/screen/filter"
)

func TestPathShape(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 "",
		"body":                             "body",
		"items[*].body":                    "items[*].body",
		"items[3].body":                    "items[*].body",
		"payload.headers[name=From].value": "payload.headers[*].value",
		"a[1][2].b":                        "a[*][*].b",
	} {
		p, err := filter.ParsePath(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := p.Shape(); got != want {
			t.Errorf("Shape(%q) = %q, want %q", in, got, want)
		}
	}
}

// A pattern key can't hold the characters a shape uses as separators, so two patterns with different keys never
// share a shape.
func TestPathShapeKeysAreUnambiguous(t *testing.T) {
	for _, in := range []string{`a["b.c"]`, `a["b[0]"]`, `a.b]c`, `a.b"c`, `a.b=c`} {
		if _, err := filter.ParsePath(in); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
}
