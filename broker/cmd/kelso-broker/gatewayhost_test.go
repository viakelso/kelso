package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// TestGatewayDialer: with KELSO_BROKER_GATEWAY_HOST an address that leads to loopback alone is dialled at that host, on
// the same port, and looked up anew each time; any other address is dialled as it is.
func TestGatewayDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "kelso.example.org":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, nil
		case "both.example.org":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")}, nil
		case "away.example.org":
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "localhost.": true, "kelso.localhost": true, "127.0.0.1": true, "127.1.2.3": true, "::1": true,
		"::ffff:127.0.0.1": true, "kelso.example.org": true,
		"both.example.org": false, "away.example.org": false, "unknown.example.org": false, "192.0.2.1": false, "notlocalhost": false,
	} {
		if got := leadsToLoopback(t.Context(), host, lookup); got != want {
			t.Errorf("%s leads to loopback: %v, want %v", host, got, want)
		}
	}
	// 127.0.0.1 stands for the gateway's container here: nothing listens on [::1] with this port.
	c, err := gatewayDialerFor("127.0.0.1", lookup)(t.Context(), "tcp", net.JoinHostPort("::1", port))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if gatewayDialerFor("", lookup) != nil {
		t.Error("without the setting every address is dialled as it is")
	}
	// Both ways to the gateway use it: the join and the running broker.
	t.Setenv("KELSO_BROKER_GATEWAY_HOST", "gateway")
	gw, err := gatewayOf(&config{Gateway: "https://localhost:8443", GatewayIdentity: strings.Repeat("A", 43)}, options{}, nil)
	if err != nil || gw.DialContext == nil {
		t.Fatalf("the running broker doesn't use it: %v", err)
	}
}
