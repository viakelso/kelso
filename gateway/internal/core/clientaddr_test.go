package core_test

import (
	"net/http"
	"net/netip"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

func TestClientAddr(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, c := range []struct{ peer, forwarded, want string }{
		{"192.0.2.1:5", "198.51.100.9", "192.0.2.1"}, // a stranger's header says nothing
		{"10.0.0.1:5", "", "10.0.0.1"},
		{"[::ffff:10.0.0.1]:5", "203.0.113.4, 198.51.100.9", "198.51.100.9"},
		{"10.0.0.1:5", "198.51.100.9, 10.0.0.2", "198.51.100.9"},
		{"10.0.0.1:5", "198.51.100.9, junk, 10.0.0.2", "10.0.0.2"},
	} {
		r := &http.Request{RemoteAddr: c.peer, Header: http.Header{"X-Forwarded-For": {c.forwarded}}}
		if got := core.ClientAddr(r, trusted); got.String() != c.want {
			t.Errorf("%s, %q: %s, want %s", c.peer, c.forwarded, got, c.want)
		}
	}
	if got := core.ClientAddr(&http.Request{RemoteAddr: "@"}, trusted); got.IsValid() {
		t.Errorf("no IP address: %s", got)
	}
}
