package egress

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/netguard"
)

// Rules are the hosts a browser may reach.
type Rules []rule

type rule struct {
	host  string // a name, an address, ".example.com" for its subdomains, or "*" for every name
	ports []uint16
}

// webPorts are open where a host is listed without a port.
var webPorts = []uint16{80, 443}

// ParseRules reads a list of hosts: "example.com", "*.example.com" for its subdomains without itself, or an address;
// each with ":port" for that port instead of 80 and 443. "*" alone allows every name on 80 and 443, but no address
// written as one, and no name with a private address (Allow).
func ParseRules(list []string) (Rules, error) {
	rules := make(Rules, 0, len(list))
	for _, s := range list {
		r, err := parseRule(s)
		if err != nil {
			return nil, fmt.Errorf("egress: host %q: %w", s, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func parseRule(s string) (rule, error) {
	if s == "*" {
		return rule{host: s, ports: webPorts}, nil
	}
	r := rule{host: s, ports: webPorts}
	if _, err := netip.ParseAddr(s); err != nil && strings.Contains(s, ":") {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			return rule{}, err
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return rule{}, fmt.Errorf("not a port: %q", port)
		}
		r = rule{host: host, ports: []uint16{uint16(n)}}
	}
	name, wildcard := strings.CutPrefix(r.host, "*.")
	name, err := netguard.CheckHost(strings.ToLower(name))
	if err != nil {
		return rule{}, err
	}
	r.host = name
	if wildcard {
		if _, err := netip.ParseAddr(name); err == nil {
			return rule{}, fmt.Errorf("an address has no subdomains")
		}
		r.host = "." + name
	}
	return r, nil
}

// Allow reports whether host, in lower case and without a dot at the end, may be reached on port, and whether a rule
// other than "*" names it. Only such a host may have a private address, if the browser host allows that: "all public
// sites" must not open the way to a service on the owner's network.
func (rs Rules) Allow(host string, port uint16) (ok, named bool) {
	for _, r := range rs {
		switch {
		case !slices.Contains(r.ports, port):
		case r.host == "*":
			// A name only: an address, also one in brackets that the dialer would take them off, has to be listed.
			if _, err := netip.ParseAddr(host); err != nil {
				if _, err := netguard.CheckHost(host); err == nil {
					ok = true
				}
			}
		case strings.HasPrefix(r.host, "."):
			if strings.HasSuffix(host, r.host) {
				return true, true
			}
		case host == r.host:
			return true, true
		}
	}
	return ok, false
}
