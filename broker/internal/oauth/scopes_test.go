package oauth

import (
	"slices"
	"testing"
)

// TestDropCovered: an entry another entry covers (a strict comma-separated superset) is dropped; plain scopes and
// equal sets are kept.
func TestDropCovered(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{[]string{"read", "read,write"}, []string{"read,write"}},
		{[]string{"read", "read,comments:create", "read,write"}, []string{"read,comments:create", "read,write"}},
		{[]string{"read:org", "repo"}, []string{"read:org", "repo"}},
		{[]string{"a,b", "b,a"}, []string{"a,b", "b,a"}},
		{[]string{"read"}, []string{"read"}},
		{nil, nil},
	} {
		if got := dropCovered(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.in, got, tc.want)
		}
	}
}
