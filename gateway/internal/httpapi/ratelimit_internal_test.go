package httpapi

import (
	"net/netip"
	"testing"
	"time"
)

// Requests that are only counted afterwards all pass at once. Without the debt a flood of them would pay one token for each
// wave; with an endless one the address would stay shut long after the flood.
func TestSpentAfterwards(t *testing.T) {
	l, now := newLimiter(RateLimit{Burst: 2, Every: time.Second}), time.Now()
	a := netip.MustParseAddr("192.0.2.1")
	for range 10 {
		if ok, _ := l.left(a, now); !ok {
			t.Fatal("looking takes a token")
		}
	}
	if len(l.buckets.keys) != 0 {
		t.Fatal("looking keeps the address")
	}
	for range 50 {
		l.spend(a, now)
	}
	if ok, wait := l.left(a, now); ok || wait != 3*time.Second {
		t.Fatalf("after the wave: %v, wait %v", ok, wait)
	}
	if ok, _ := l.left(a, now.Add(2500*time.Millisecond)); ok {
		t.Fatal("the wave cost one token")
	}
	if ok, _ := l.left(a, now.Add(3*time.Second)); !ok {
		t.Fatal("the address stays shut")
	}
}

func TestIPv6AddressesShareTheirSlash64(t *testing.T) {
	l := newLimiter(RateLimit{Burst: 1, Every: time.Hour})
	now := time.Now()
	if ok, _ := l.allow(netip.MustParseAddr("2001:db8:1:2::1"), now); !ok {
		t.Fatal("first")
	}
	if ok, _ := l.allow(netip.MustParseAddr("2001:db8:1:2:ffff::9"), now); ok {
		t.Fatal("same /64 got a fresh bucket")
	}
	if ok, _ := l.allow(netip.MustParseAddr("2001:db8:1:3::1"), now); !ok {
		t.Fatal("another /64 shares the bucket")
	}
	if ok, _ := l.allow(netip.MustParseAddr("192.0.2.1"), now); !ok {
		t.Fatal("ipv4")
	}
}
