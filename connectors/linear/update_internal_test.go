package linear

import (
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// TestWholeList: a list the field update names ids from is whole only without a next and without the service
// holding results back (a cursor kelso can't carry, a cut); items it withheld are none an update could name.
func TestWholeList(t *testing.T) {
	for _, c := range []struct {
		next string
		inc  kit.Incomplete
		want bool
	}{
		{"", nil, true},
		{"", kit.Incomplete{kit.IncompleteWithheld}, true},
		{"c1", nil, false},
		{"", kit.Incomplete{kit.IncompleteServiceCap}, false},
		{"", kit.Incomplete{kit.IncompleteWithheld, kit.IncompleteServiceTimeout}, false},
	} {
		if got := wholeList(c.next, kit.PageState{Incomplete: c.inc}); got != c.want {
			t.Errorf("next %q incomplete %v: %v, want %v", c.next, c.inc, got, c.want)
		}
	}
}
