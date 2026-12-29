package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// Resolver looks up the addresses of a host. *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// StaticResolver answers from a fixed map of lower-case host names to addresses: pins written by the local
// operator, and tests. Unknown hosts fail.
type StaticResolver map[string][]netip.Addr

// LookupNetIP implements Resolver.
func (r StaticResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if a, ok := r[strings.ToLower(host)]; ok && len(a) > 0 {
		return append([]netip.Addr(nil), a...), nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// DialFunc connects to an address of the form "ip:port".
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Dialer is the guarded dialer for outbound connections (06 Verification order, step 10). Use DialContext as an
// http.Transport's DialContext: TLS on top still uses the request's host name for SNI and certificate checks,
// while the TCP connection goes only to an address this dialer checked.
//
// The zero value resolves with net.DefaultResolver, allows no private hosts, and dials with a net.Dialer whose
// Control hook checks the address once more at connect time.
type Dialer struct {
	// Resolver resolves host names. Nil means net.DefaultResolver.
	Resolver Resolver
	// AllowPrivate lists the hosts (lower-case names or IP literals, as in a Target) that may resolve to private
	// addresses: self-hosted services whose fence the local operator configured. Forbidden addresses stay
	// forbidden for every host.
	AllowPrivate []string
	// ExtraForbidden lists further ranges that are Forbidden for every host, on top of the built-in classes.
	// Sites whose DNS64 synthesizes AAAA records under a network-specific NAT64 prefix (not 64:ff9b::/96) list
	// that prefix here: netguard cannot see the IPv4 address inside it, so "NSP::169.254.169.254" would otherwise
	// be Public. Internal ranges with public addresses belong here too.
	ExtraForbidden []netip.Prefix
	// Dial connects to a checked "ip:port". Nil means a net.Dialer with a connect-time check.
	Dial DialFunc
}

// checkAddr is CheckAddr plus ExtraForbidden.
func (d *Dialer) checkAddr(a netip.Addr, allowPrivate bool) error {
	u := a.Unmap()
	inner, embedded := EmbeddedIPv4(u)
	for _, p := range d.ExtraForbidden {
		if p.Contains(u) || embedded && p.Contains(inner) {
			return &BlockedError{Addr: a, Class: Forbidden}
		}
	}
	return CheckAddr(a, allowPrivate)
}

func (d *Dialer) privateAllowed(host string) bool {
	for _, h := range d.AllowPrivate {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

// Check resolves host and checks every address it resolves to. It returns the checked addresses in resolver
// order. If any address is blocked, the host is refused as a whole: a name that resolves to a metadata address
// next to a public one is not "partly fine".
func (d *Dialer) Check(ctx context.Context, host string) ([]netip.Addr, error) {
	allow := d.privateAllowed(host)
	literal := host
	if len(literal) >= 2 && literal[0] == '[' && literal[len(literal)-1] == ']' {
		literal = literal[1 : len(literal)-1]
	}
	if a, err := netip.ParseAddr(literal); err == nil {
		if err := d.checkAddr(a, allow); err != nil {
			return nil, err
		}
		return []netip.Addr{a.Unmap()}, nil
	}
	if _, err := CheckHost(strings.ToLower(host)); err != nil {
		return nil, err
	}
	r := d.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("netguard: resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, &BlockedError{Host: host}
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if err := d.checkAddr(a, allow); err != nil {
			var be *BlockedError
			if errors.As(err, &be) {
				be.Host = host
			}
			return nil, err
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// DialContext resolves the host of address ("host:port"), checks every resolved address, and connects to the
// first checked address that answers. Only "tcp", "tcp4" and "tcp6" are supported.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("netguard: network %q is not supported", network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("netguard: %w", err)
	}
	if _, err := parsePort(port); err != nil {
		return nil, err
	}
	addrs, err := d.Check(ctx, host)
	if err != nil {
		return nil, err
	}
	dial := d.Dial
	if dial == nil {
		allow := d.privateAllowed(host)
		nd := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("netguard: connect-time address %q: %w", address, err)
			}
			return d.checkAddr(ap.Addr(), allow)
		}}
		dial = nd.DialContext
	}
	var lastErr error
	for _, a := range addrs {
		if network == "tcp4" && !a.Is4() || network == "tcp6" && !a.Is6() {
			continue
		}
		c, err := dial(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("netguard: %s has no %s address", host, network)
	}
	return nil, lastErr
}
