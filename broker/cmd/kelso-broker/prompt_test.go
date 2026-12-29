package main

import (
	"strings"
	"testing"
)

// The host prompt says, per slot, what it asks for and where to get it, from the connector's setup guide.
func TestSecretAskSaysWhatAndWhere(t *testing.T) {
	got := secretAskText("con_x", "github", 1, "default")
	for _, want := range []string{"Connection con_x (github v1), slot default", "personal access token", "https://github.com/settings/personal-access-tokens/new"} {
		if !strings.Contains(got, want) {
			t.Errorf("default slot: %q lacks %q", got, want)
		}
	}
	if got := secretAskText("con_x", "github", 1, "app"); !strings.Contains(got, "client secret of your GitHub OAuth app") ||
		!strings.Contains(got, "--client-id") || !strings.Contains(got, "https://github.com/settings/developers") {
		t.Errorf("app slot: %q", got)
	}
	if got := secretAskText("con_x", "github", 1, "stream"); got != "" {
		t.Errorf("a slot without a guide entry: %q", got)
	}
	if secretLabel("app") != "Client secret" || secretLabel("default") != "Token" || secretLabel("webhook") != "Secret" {
		t.Error("labels")
	}
}

// The prompt names where the secret will be sent, from the broker's own record.
func TestFenceText(t *testing.T) {
	port := uint16(8443)
	got := fenceText([]fenceJSON{{Scheme: "https", Host: "jira.example.com", PathPrefix: "/rest/api/2/"},
		{Scheme: "https", Host: "auth.example.com", Port: &port, PathPrefix: "/token"}})
	if got != "https://jira.example.com/rest/api/2/ and https://auth.example.com:8443/token" {
		t.Errorf("fenceText = %q", got)
	}
	if fenceText(nil) != "" {
		t.Error("no entries")
	}
}
