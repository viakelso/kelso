package oauth

import (
	"testing"

	"viakelso.com/kelso/pkg/netguard"
)

func TestAuthParam(t *testing.T) {
	for h, want := range map[string]string{
		`Bearer realm="OAuth", resource_metadata="https://mcp.example/.well-known/oauth-protected-resource/mcp"`: "https://mcp.example/.well-known/oauth-protected-resource/mcp",
		`Bearer resource_metadata=https://a.example/x, scope="read"`:                                             "https://a.example/x",
		`Bearer xresource_metadata="https://evil.example/", resource_metadata="https://a.example/m"`:             "https://a.example/m",
		`Bearer realm="x"`: "",
	} {
		if got, _ := authParam(h, "resource_metadata"); got != want {
			t.Errorf("%s: %q, want %q", h, got, want)
		}
	}
}

func TestSameResourceAndMetadataURLs(t *testing.T) {
	srv, _ := netguard.ParseURL("https://mcp.example/mcp")
	for r, want := range map[string]bool{"https://mcp.example/mcp": true, "https://mcp.example": true,
		"https://mcp.example/": true, "https://mcp.example/mc": false, "https://other.example/mcp": false,
		"https://mcp.example/mcp/deeper": false} {
		if sameResource(r, srv) != want {
			t.Errorf("%s: %v", r, !want)
		}
	}
	if u := resourceMetadataURLs(srv); len(u) != 2 || u[0] != "https://mcp.example/.well-known/oauth-protected-resource/mcp" {
		t.Errorf("prm urls %v", u)
	}
	iss, _ := parseOrigin("https://auth.example/realm1")
	if u := authServerMetadataURLs(iss); len(u) != 3 || u[0] != "https://auth.example/.well-known/oauth-authorization-server/realm1" ||
		u[2] != "https://auth.example/realm1/.well-known/openid-configuration" {
		t.Errorf("as urls %v", u)
	}
}
