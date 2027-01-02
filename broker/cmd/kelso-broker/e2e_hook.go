//go:build kelso_e2e

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/netguard"
)

// e2eServicesEnv names the variable the end-to-end hook reads. This file is compiled only with the kelso_e2e build
// tag (conformance/e2e builds the broker with it); release and default builds don't contain it, which
// conformance/e2e checks on the default binary.
const e2eServicesEnv = "KELSO_E2E_SERVICES"

// e2eOptions points the broker's outbound connections at in-process service fakes: KELSO_E2E_SERVICES lists
// host=ip:port pairs. Listed hosts resolve to their ip and every connection to that ip goes to its port; with
// host:port=ip:port only connections to that port of the host's do, so that several fakes share one ip. Hosts not
// listed don't resolve at all, so the hook never widens what netguard lets through. The SSRF check still runs for
// every connection; listed hosts may be private (the fakes are on loopback).
func e2eOptions(e *env) error {
	if err := e2eWatchClock(e); err != nil { // e2e_clock.go
		return err
	}
	if err := e2eRateGroups(e); err != nil { // e2e_rategroups.go
		return err
	}
	if err := e2eProviderRules(e); err != nil { // e2e_providerrules.go; after the rate groups, which replace the manifests
		return err
	}
	spec := os.Getenv(e2eServicesEnv)
	if spec == "" {
		return nil
	}
	_, _ = fmt.Fprintln(e.stderr, "kelso-broker: WARNING: end-to-end test build: outbound connections go to "+
		e2eServicesEnv+" fakes; never run this binary in production")
	res := netguard.StaticResolver{}
	ports, exact := map[netip.Addr]string{}, map[netip.AddrPort]string{}
	var allow []string
	for _, kv := range strings.Split(spec, ",") {
		host, addr, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			return fmt.Errorf("%s: want host=ip:port, got %q", e2eServicesEnv, kv)
		}
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return fmt.Errorf("%s: %q: %w", e2eServicesEnv, kv, err)
		}
		port := fmt.Sprint(ap.Port())
		if name, asked, ok := strings.Cut(host, ":"); ok {
			n, err := strconv.ParseUint(asked, 10, 16)
			if err != nil {
				return fmt.Errorf("%s: %q: %w", e2eServicesEnv, kv, err)
			}
			name = strings.ToLower(name)
			exact[netip.AddrPortFrom(ap.Addr().Unmap(), uint16(n))] = port
			res[name] = []netip.Addr{ap.Addr().Unmap()}
			allow = append(allow, name)
			continue
		}
		if p, dup := ports[ap.Addr().Unmap()]; dup && p != port {
			return fmt.Errorf("%s: %s is listed with two ports", e2eServicesEnv, ap.Addr())
		}
		host = strings.ToLower(host)
		ports[ap.Addr().Unmap()] = port
		res[host] = []netip.Addr{ap.Addr().Unmap()}
		allow = append(allow, host)
	}
	var nd net.Dialer
	e.opts.dialer = &netguard.Dialer{Resolver: res, AllowPrivate: allow,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return nil, err
			}
			port, ok := exact[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())]
			if !ok {
				port, ok = ports[ap.Addr().Unmap()]
			}
			if !ok {
				return nil, fmt.Errorf("%s: %s is not a listed fake", e2eServicesEnv, address)
			}
			return nd.DialContext(ctx, network, net.JoinHostPort(ap.Addr().Unmap().String(), port))
		}}
	return nil
}
