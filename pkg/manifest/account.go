package manifest

import (
	"strings"

	"viakelso.com/kelso/pkg/netguard"
)

// AccountHost is the server a connection's account ids are unique on: the host, with its port unless that is the
// scheme's, of the connection's first default fence entry. It is "" when the connector alone is enough
// (Account.PerServer), and when the config doesn't resolve.
func AccountHost(m Manifest, config map[string]string) string {
	if m.Account == nil || m.Account.PerServer == nil || !*m.Account.PerServer {
		return ""
	}
	fence, err := ResolveFence(m, config)
	if err != nil || len(fence["default"]) == 0 {
		return ""
	}
	e := fence["default"][0]
	t := netguard.Target{Host: e.Host}
	if e.Port != nil {
		t.Port = *e.Port
	}
	return t.Authority()
}

// accountServer is the authority template of the first default fence entry, which AccountHost and the broker's account
// index take the server from.
func accountServer(m Manifest) string {
	if len(m.Fence["default"]) == 0 {
		return ""
	}
	_, rest, _ := strings.Cut(m.Fence["default"][0], "://")
	authority, _, _ := strings.Cut(rest, "/")
	return authority
}
