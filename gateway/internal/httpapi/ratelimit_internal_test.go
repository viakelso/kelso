package httpapi

import (
	"net/netip"
	"testing"
	"time"
)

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
