package netguard

import (
	"errors"
	"fmt"
	"net/netip"
)

// Class is what the SSRF guard thinks of an address.
type Class int

const (
	// Public addresses may always be connected to.
	Public Class = iota
	// Private addresses (loopback, RFC 1918, CGNAT, ULA, …) only when the caller allows the host.
	Private
	// Forbidden addresses (link-local, metadata, unspecified, multicast, reserved) never.
	Forbidden
)

func (c Class) String() string {
	switch c {
	case Public:
		return "public"
	case Private:
		return "loopback or private"
	default:
		return "link-local, metadata or reserved"
	}
}

// ErrBlocked is wrapped by every refusal of the SSRF guard.
var ErrBlocked = errors.New("netguard: address blocked")

// BlockedError says which address was refused and why. It never carries a URL.
type BlockedError struct {
	Host  string     // the host that was being dialed, when known
	Addr  netip.Addr // the refused address (invalid when the host had no address)
	Class Class
}

func (e *BlockedError) Error() string {
	if !e.Addr.IsValid() {
		return fmt.Sprintf("netguard: %s resolved to no address", e.Host)
	}
	if e.Host != "" && e.Host != e.Addr.String() {
		return fmt.Sprintf("netguard: %s resolved to %s, which is %s", e.Host, e.Addr, e.Class)
	}
	return fmt.Sprintf("netguard: %s is %s", e.Addr, e.Class)
}

// Unwrap makes errors.Is(err, ErrBlocked) hold.
func (e *BlockedError) Unwrap() error { return ErrBlocked }

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// forbidden ranges are never connected to. Cross-checked against the IANA IPv4 and IPv6 Special-Purpose Address
// Registries: every entry there that is not globally reachable is either here or in private (loopback, RFC 1918,
// CGNAT, ULA, benchmarking, local-use NAT64); the address-translation ranges (::ffff:0:0/96, 64:ff9b::/96, 2002::/16,
// Teredo) are checked through EmbeddedIPv4. A few globally reachable anycast assignments inside these blocks (AS112,
// AMT, PCP/TURN anycast) are forbidden too: no connector targets them.
var forbidden = prefixes(
	"0.0.0.0/8",          // "this network", includes the unspecified address
	"169.254.0.0/16",     // link-local, cloud metadata (169.254.169.254)
	"100.100.100.200/32", // Alibaba Cloud metadata (inside CGNAT, so checked first)
	"168.63.129.16/32",   // Azure platform endpoint (WireServer, DNS, health probes); public space
	"192.0.0.0/24",       // IETF protocol assignments, includes Oracle Cloud metadata (192.0.0.192)
	"192.0.2.0/24",       // documentation (TEST-NET-1)
	"192.88.99.0/24",     // deprecated 6to4 relay anycast (RFC 7526)
	"198.51.100.0/24",    // documentation (TEST-NET-2)
	"203.0.113.0/24",     // documentation (TEST-NET-3)
	"224.0.0.0/4",        // multicast
	"240.0.0.0/4",        // reserved, includes the limited broadcast address
	"::/128",             // unspecified
	"100::/64",           // discard-only (RFC 6666)
	"100:0:0:1::/64",     // dummy IPv6 prefix (RFC 9780)
	// IETF protocol assignments 2001::/23 except Teredo (2001::/32, checked as its embedded IPv4): benchmarking
	// 2001:2::/48, ORCHID 2001:10::/28, ORCHIDv2 2001:20::/28, AMT, AS112 and the 2001:1::x anycast addresses.
	"2001:1::/32",
	"2001:2::/31",
	"2001:4::/30",
	"2001:8::/29",
	"2001:10::/28",
	"2001:20::/27",
	"2001:40::/26",
	"2001:80::/25",
	"2001:100::/24",
	"2001:db8::/32", // documentation
	"3fff::/20",     // documentation (RFC 9637)
	"5f00::/16",     // SRv6 SIDs (RFC 9602)
	"fe80::/10",     // link-local
	"fd00:ec2::/32", // AWS metadata over IPv6 (inside ULA, so checked first)
	"ff00::/8",      // multicast
)

// private ranges are connected to only for allowed hosts.
var private = prefixes(
	"127.0.0.0/8",    // loopback
	"10.0.0.0/8",     // RFC 1918
	"172.16.0.0/12",  // RFC 1918
	"192.168.0.0/16", // RFC 1918
	"100.64.0.0/10",  // CGNAT, tailnets
	"198.18.0.0/15",  // benchmarking
	"::1/128",        // loopback
	"fc00::/7",       // unique local, tailnets (fd7a:115c:a1e0::/48)
	"fec0::/10",      // site-local (deprecated, still routed in places)
	"64:ff9b:1::/48", // local-use NAT64 (RFC 8215): translates into private space
)

// EmbeddedIPv4 returns the IPv4 address an IPv6 address carries and routes to: IPv4-mapped (::ffff:0:0/96),
// IPv4-translated (::ffff:0:0:0/96), IPv4-compatible (::/96, except :: and ::1), NAT64 (64:ff9b::/96), 6to4
// (2002::/16) and Teredo (2001::/32, client address inverted).
func EmbeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	zero := func(from, to int) bool {
		for _, x := range b[from:to] {
			if x != 0 {
				return false
			}
		}
		return true
	}
	v4 := func(x []byte) netip.Addr { return netip.AddrFrom4([4]byte{x[0], x[1], x[2], x[3]}) }
	switch {
	case zero(0, 10) && b[10] == 0xff && b[11] == 0xff: // ::ffff:a.b.c.d
		return v4(b[12:]), true
	case zero(0, 8) && b[8] == 0xff && b[9] == 0xff && zero(10, 12): // ::ffff:0:a.b.c.d
		return v4(b[12:]), true
	case zero(0, 12) && !zero(12, 16) && (!zero(12, 15) || b[15] != 1): // ::a.b.c.d, not :: or ::1
		return v4(b[12:]), true
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && zero(4, 12): // 64:ff9b::a.b.c.d
		return v4(b[12:]), true
	case b[0] == 0x20 && b[1] == 0x02: // 2002:AABB:CCDD::
		return v4(b[2:6]), true
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0: // Teredo
		return netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff}), true
	}
	return netip.Addr{}, false
}

func classifyOne(a netip.Addr) Class {
	for _, p := range forbidden {
		if p.Contains(a) {
			return Forbidden
		}
	}
	for _, p := range private {
		if p.Contains(a) {
			return Private
		}
	}
	return Public
}

// Classify returns the class of an address. Scoped addresses (with a zone) and invalid addresses are Forbidden.
// An IPv6 address that embeds an IPv4 address gets the stricter class of the two.
func Classify(a netip.Addr) Class {
	if !a.IsValid() || a.Zone() != "" {
		return Forbidden
	}
	c := classifyOne(a)
	if inner, ok := EmbeddedIPv4(a); ok {
		c = max(c, classifyOne(inner))
	}
	return c
}

// CheckAddr returns nil when a may be connected to: Public always, Private only with allowPrivate, Forbidden
// never. The error is a *BlockedError.
func CheckAddr(a netip.Addr, allowPrivate bool) error {
	switch c := Classify(a); {
	case c == Public, c == Private && allowPrivate:
		return nil
	default:
		return &BlockedError{Addr: a, Class: c}
	}
}
