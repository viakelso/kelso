package main

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
)

// gatewayDialer opens the connections to the gateway at origin. In a container, a gateway address that leads to the loopback
// interface (https://localhost:8443, the default install) leads to the container itself, where no gateway listens.
// KELSO_BROKER_GATEWAY_HOST names the gateway's own container then: such an address is dialled there, on its port. It is
// looked up for every connection, so a restarted or recreated gateway is found again. Only the route changes: the
// certificate, the pinned identity and the address that a connection is checked for stay the gateway's. Any other address
// is dialled as it is, such as a proxy's, which may be on loopback too and gets its own password. nil, when it isn't set.
func gatewayDialer(origin string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return gatewayDialerFor(os.Getenv("KELSO_BROKER_GATEWAY_HOST"), origin, net.DefaultResolver.LookupNetIP)
}

func gatewayDialerFor(gateway, origin string, lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)) func(context.Context, string, string) (net.Conn, error) {
	if gateway == "" {
		return nil
	}
	own := hostPort(origin)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, port, err := net.SplitHostPort(addr); err == nil && strings.EqualFold(addr, own) && leadsToLoopback(ctx, host, lookup) {
			addr = net.JoinHostPort(gateway, port)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}

// hostPort is the host and port that an https origin is dialled at.
func hostPort(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// leadsToLoopback reports whether host is, or resolves to, loopback addresses alone. A localhost name needs no lookup:
// not every resolver knows the names below it.
func leadsToLoopback(ctx context.Context, host string, lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)) bool {
	if name := strings.ToLower(strings.TrimSuffix(host, ".")); name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return true
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().IsLoopback()
	}
	addrs, err := lookup(ctx, "ip", host)
	for _, a := range addrs {
		if !a.Unmap().IsLoopback() {
			return false
		}
	}
	return err == nil && len(addrs) > 0
}
