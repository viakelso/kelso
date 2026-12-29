package verify

import (
	"bytes"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/grant"
)

func TestReplayCacheExpires(t *testing.T) {
	c := newReplayCache()
	t0 := time.Unix(1_800_000_000, 0)
	gid := func(i int) []byte { return bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 8) }
	for i := range 1000 {
		if err := c.claim(gid(i), t0.Add(time.Duration(i%90)*time.Second), t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.claim(gid(5), t0.Add(time.Minute), t0); grant.RefusalCode(err) != grant.RefusalGrantReplayed {
		t.Fatalf("replay: %v", err)
	}
	c.mu.Lock()
	c.expire(t0.Add(45 * time.Second))
	n := len(c.seen)
	c.mu.Unlock()
	if n != 495 { // i%90 ≥ 45: 11 × 45 of the first 990, none of the last 10
		t.Fatalf("%d entries left after 45 s", n)
	}
	// After a long idle gap every entry is gone, and a gid can be reused once its window passed.
	if err := c.claim(gid(5), t0.Add(time.Hour+time.Minute), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.seen) != 1 || len(c.byExp) != 1 {
		t.Fatalf("%d entries, %d buckets", len(c.seen), len(c.byExp))
	}
}
