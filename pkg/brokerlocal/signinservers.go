package brokerlocal

import (
	"net"
	"net/url"
	"slices"
	"strconv"

	"viakelso.com/kelso/pkg/netguard"
)

// Host admission is local operator data, not a connection or a tunnel order.
const (
	MaxHostListBytes = 1 << 20
	MaxSignInServers = 1000
	SignInPublic     = "public"
	SignInList       = "list"
)

// ServerNotChosen is the host of a connection that a person is still connecting: they type the server with their token or
// password. The name can't exist (RFC 6761), so until then nothing can be sent anywhere. It stands for mail's login too.
const ServerNotChosen = "not-chosen.invalid"

// UsualMailPort says whether port is one that mailbox providers use for people's mail programs: 993, 465 and 587 (RFC 8314), and 143
// for IMAP with STARTTLS (RFC 3501). Port 25 is for mail between servers, and 2525 is a second port of sending services, which have
// no mailboxes. Without this bound whoever may type a server could use the pool's host to find the open ports of others.
func UsualMailPort(scheme string, port uint16) bool {
	if scheme == "imap" {
		return port == 993 || port == 143
	}
	return scheme == "submission" && (port == 465 || port == 587)
}

// SignInServers opens a service to public servers (mail's only on UsualMailPort), listed servers, or both. Listed origins may resolve to private
// addresses; the network guard's always-forbidden ranges still apply. An absent service is closed.
type SignInServers struct {
	Service string   `cbor:"service" json:"service"`
	Mode    string   `cbor:"mode" json:"mode"`
	Servers []string `cbor:"servers,omitempty" json:"servers,omitempty"`
}

// SignInOrigin parses an exact origin for host admission. Ports are explicit, even 443; no credentials, paths or
// wildcards are accepted. It does not replace the connector's fence, TLS policy or the DNS/connect-time checks.
func SignInOrigin(service, origin string) (scheme, host string, port uint16, err error) {
	bad := func() (string, string, uint16, error) {
		return "", "", 0, invalid("sign_in_servers", "an origin needs the service's protocol, a canonical host and an explicit port, without a path")
	}
	if len(origin) > 300 {
		return bad()
	}
	u, e := url.Parse(origin)
	if e != nil || u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return bad()
	}
	switch service {
	case "mail":
		if !IsMailScheme(u.Scheme) {
			return bad()
		}
	case "gitlab", "mattermost":
		if u.Scheme != "https" {
			return bad()
		}
	default:
		return bad()
	}
	h, p, e := net.SplitHostPort(u.Host)
	if e != nil {
		return bad()
	}
	if _, e := netguard.CheckHost(h); e != nil {
		return bad()
	}
	n, e := strconv.ParseUint(p, 10, 16)
	if e != nil || n == 0 || origin != u.Scheme+"://"+net.JoinHostPort(h, strconv.FormatUint(n, 10)) {
		return bad()
	}
	return u.Scheme, h, uint16(n), nil
}

func validateSignInServers(rules []SignInServers) error {
	if len(rules) > 3 {
		return invalid("sign_in_servers", "at most 3 services")
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if r.Service != "mail" && r.Service != "mattermost" && r.Service != "gitlab" {
			return invalid("sign_in_servers", "service must be mail, mattermost or gitlab")
		}
		if seen[r.Service] {
			return invalid("sign_in_servers", "a service stands in the list twice")
		}
		seen[r.Service] = true
		if r.Mode != SignInPublic && r.Mode != SignInList {
			return invalid("sign_in_servers", "mode must be public or list")
		}
		if len(r.Servers) > MaxSignInServers {
			return invalid("sign_in_servers", "at most %d origins per service", MaxSignInServers)
		}
		if r.Mode == SignInList && len(r.Servers) == 0 {
			return invalid("sign_in_servers", "list needs at least one origin; remove the service to close it")
		}
		origins := map[string]bool{}
		for _, origin := range r.Servers {
			if _, _, _, err := SignInOrigin(r.Service, origin); err != nil {
				return err
			}
			if origins[origin] {
				return invalid("sign_in_servers", "an origin stands in the list twice")
			}
			origins[origin] = true
		}
	}
	return nil
}

// AdmitsSignIn reports the host's decision only: public still needs the network guard's public-address check.
// private is true only for this exact listed origin, never for another port or service on the same host.
func (l HostList) AdmitsSignIn(service, origin string) (allowed, private bool) {
	scheme, _, port, err := SignInOrigin(service, origin)
	if err != nil {
		return false, false
	}
	for _, r := range l.SignInServers {
		if r.Service != service {
			continue
		}
		listed := slices.Contains(r.Servers, origin)
		return listed || r.Mode == SignInPublic && (service != "mail" || UsualMailPort(scheme, port)), listed
	}
	return false, false
}
