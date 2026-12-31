package app

import (
	"testing"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/sdk/go/api"
)

// A sign-in for the MCP servers has the connector's kinds only when a client of its own runs it. Without that check a
// server's own sign-in would be asked for a kind it doesn't have.
func TestSignInKindsOfTheMCPServers(t *testing.T) {
	slot := "mcp"
	c := &api.Connection{McpSignInSlot: &slot, CredentialSlots: &[]string{"default", "app", "mcp"},
		Setup: &api.ConnectorSetup{Variants: []api.ConnectorSetupVariant{{Variant: "read", Kind: manifest.AuthOAuth2}, {Variant: "write", Kind: manifest.AuthOAuth2}}}}
	if kinds, _ := signInKinds(c, slot); len(kinds) != 0 {
		t.Errorf("a server's own sign-in: %v", kinds)
	}
	*c.CredentialSlots = append(*c.CredentialSlots, "mcp_app")
	if kinds, _ := signInKinds(c, slot); len(kinds) != 2 {
		t.Errorf("with a client of its own: %v", kinds)
	}
}
