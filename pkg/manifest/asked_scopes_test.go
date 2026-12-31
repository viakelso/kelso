package manifest

import (
	"slices"
	"testing"
)

// A scope entry with a comma in it can be typed the way it reads; what means no entry is refused, never widened to one
// that asks for more or narrowed to one that asks for less.
func TestAskedScopes(t *testing.T) {
	linear, github := []string{"read", "read,write"}, []string{"repo", "read:org"}
	for _, tc := range []struct {
		listed, asked, want []string
	}{
		{linear, nil, nil},
		{linear, []string{"read"}, []string{"read"}},
		{linear, []string{"read,write"}, []string{"read,write"}},
		{linear, []string{"read", "read,write"}, []string{"read", "read,write"}},
		{linear, []string{"read", "write"}, []string{"read,write"}},
		{linear, []string{"write", "read"}, []string{"read,write"}},
		{linear, []string{"read write"}, []string{"read,write"}},
		{linear, []string{"write, read"}, []string{"read,write"}},
		{github, []string{"repo read:org"}, []string{"read:org", "repo"}},
		{github, []string{"repo,read:org"}, []string{"read:org", "repo"}},
	} {
		if got, ok := AskedScopes(tc.listed, tc.asked); !ok || !slices.Equal(got, tc.want) {
			t.Errorf("%v of %v: %v %v, want %v", tc.asked, tc.listed, got, ok, tc.want)
		}
	}
	for _, tc := range []struct{ listed, asked []string }{
		{linear, []string{"write"}},
		{linear, []string{"read", "write", "admin"}},
		{linear, []string{","}},
		{linear, []string{""}},
		{linear[:1], []string{"read", "write"}},
		{github, []string{"repo", "gist"}},
		{nil, []string{"read"}},
	} {
		if got, ok := AskedScopes(tc.listed, tc.asked); ok {
			t.Errorf("%v of %v: accepted as %v", tc.asked, tc.listed, got)
		}
	}
}
