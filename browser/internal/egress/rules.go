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
	host  string // a name, an address, or ".example.com" for its subdomains
	ports []uint16
}

// webPorts are open where a host is listed without a port.
var webPorts = []uint16{80, 443}

// ParseRules reads a list of hosts: "example.com", "*.example.com" for its subdomains without itself, or an address;
// each with ":port" for that port instead of 80 and 443.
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

// Allow reports whether host, in lower case and without a dot at the end, may be reached on port.
func (rs Rules) Allow(host string, port uint16) bool {
	return slices.ContainsFunc(rs, func(r rule) bool {
		if !slices.Contains(r.ports, port) {
			return false
		}
		if strings.HasPrefix(r.host, ".") {
			return strings.HasSuffix(host, r.host)
		}
		return host == r.host
	})
}
