package telegram

import (
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// A peek that leaves matching updates out past limit names items with how many matched, or with null when the
// Bot API's whole answer was read (more may be pending behind it); one that lists every match names nothing.
func TestCutUpdates(t *testing.T) {
	for _, c := range []struct {
		total, kept, read int
		want              *int // nil: null
		named             bool
	}{
		{total: 5, kept: 5, read: 30},
		{total: 5, kept: 5, read: maxUpdates, named: true},
		{total: 9, kept: 3, read: 30, want: new(9), named: true},
		{total: 9, kept: 3, read: maxUpdates, named: true},
	} {
		var tr kit.Truncated
		cutUpdates(&tr, c.total, c.kept, c.read)
		n, ok := tr["items"]
		if ok != c.named || (c.want == nil) != (n == nil) || c.want != nil && *n != *c.want {
			t.Errorf("%+v: truncated %v", c, tr)
		}
	}
}
