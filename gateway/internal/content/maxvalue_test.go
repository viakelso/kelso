package content_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// TestMaxValueBytesFollowsTheResponseSize: the largest kept value derives from the response size, with room for a
// whole response's document base64-encoded, so raising the setting raises it.
func TestMaxValueBytesFollowsTheResponseSize(t *testing.T) {
	for _, n := range []uint64{tunnelwire.MinMaxResponse, tunnelwire.DefaultMaxResponse, tunnelwire.MaxMaxResponse} {
		if got := uint64(content.MaxValueBytes(n)); got < (n+2)/3*4 || got > 2*n+(1<<20) {
			t.Errorf("MaxValueBytes(%d) = %d", n, got)
		}
	}
}
