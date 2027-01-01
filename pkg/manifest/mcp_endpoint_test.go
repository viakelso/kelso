package manifest

import (
	"testing"

	"viakelso.com/kelso/pkg/netguard"
)

// A declared endpoint remains the MCP transport with a query, a trailing slash or a child path. Ordinary API
// paths on that origin remain HTTP paths; a similar prefix is not a child of the endpoint.
func TestADeclaredMCPEndpointUsesTheMCPRoute(t *testing.T) {
	m := Manifest{MCP: MCPServers{{URL: "https://mcp.example/mcp"}}}
	for raw, want := range map[string]bool{
		"https://mcp.example/mcp":                       true,
		"https://mcp.example:443/mcp?session=synthetic": true,
		"https://MCP.EXAMPLE/mcp/":                      true,
		"https://mcp.example/mcp/session":               true,
		"https://mcp.example/mcp-other":                 false,
		"https://mcp.example/api":                       false,
		"https://other.example/mcp":                     false,
		"https://mcp.example:8443/mcp":                  false,
	} {
		t.Run(raw, func(t *testing.T) {
			target, err := netguard.ParseURL(raw)
			if err != nil {
				t.Fatal(err)
			}
			if m.MCPEndpoint(target) != want {
				t.Fatal("wrong protocol route")
			}
		})
	}
}
