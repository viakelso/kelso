package core

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// ClientAddr is the peer address of r, or the right-most X-Forwarded-For hop outside trusted when the peer is one of
// those proxies. It is the zero Addr when the peer has no IP address.
func ClientAddr(r *http.Request, trusted []netip.Prefix) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	isTrusted := func(p netip.Prefix) bool { return p.Contains(addr) }
	if !slices.ContainsFunc(trusted, isTrusted) {
		return addr
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		a, err := netip.ParseAddr(strings.TrimSpace(hop))
		if err != nil {
			return addr // a malformed hop: stop at the last good one
		}
		if addr = a.Unmap(); !slices.ContainsFunc(trusted, isTrusted) {
			return addr
		}
	}
	return addr
}

// AddrGroup is what a limit per client address counts by: an IPv4 address each, and IPv6 by /64, one subscriber's
// allocation, so rotating addresses inside a prefix doesn't buy more.
func AddrGroup(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}
