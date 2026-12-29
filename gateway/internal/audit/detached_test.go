package audit_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
)

// An entry's write outlives its caller, but not forever: the caller's end doesn't cancel it, a deadline does.
func TestDetachedOutlivesTheCallerWithinABound(t *testing.T) {
	type key struct{}
	parent, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "v"))
	ctx, done := audit.Detached(parent)
	defer done()
	cancel()
	if ctx.Err() != nil {
		t.Fatal("the caller's end cancelled the write")
	}
	if ctx.Value(key{}) != "v" {
		t.Fatal("the caller's values are lost")
	}
	dl, ok := ctx.Deadline()
	if !ok || time.Until(dl) > audit.DetachedTimeout {
		t.Fatalf("deadline %v, %v", dl, ok)
	}
}
