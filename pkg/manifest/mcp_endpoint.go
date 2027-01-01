package manifest

import (
	"strings"

	"viakelso.com/kelso/pkg/netguard"
)

// MCPEndpoint reports whether target belongs to a declared MCP transport. The endpoint and its children use the
// MCP route, which keeps protocol state and person answers apart from ordinary HTTP responses. Query parameters
// do not create another endpoint. Both targets have netguard's canonical host, port and path spelling.
func (m *Manifest) MCPEndpoint(target netguard.Target) bool {
	for _, server := range m.MCP {
		endpoint, err := netguard.ParseURL(server.URL)
		if err != nil || endpoint.Host != target.Host || endpoint.Port != target.Port {
			continue
		}
		root := strings.TrimSuffix(endpoint.Path, "/")
		if target.Path == root || strings.HasPrefix(target.Path, root+"/") {
			return true
		}
	}
	return false
}
