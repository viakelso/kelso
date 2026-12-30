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

// The prompt names where the secret will be sent, from the broker's own record: the slot's servers, apart from them the
// file hosts that get it too, and for an app's secret the token endpoint.
func TestSecretAskNamesTheServers(t *testing.T) {
	destination := []string{
		"config host=jira.example.com",
		"connector unknown 1",
		"fence default https://auth.example.com:8443/token",
		"fence default https://jira.example.com/rest/api/2/",
		"fence oauth https://login.example.com/token",
		"files default https://files.example.com/",
	}
	rec := recordJSON{ID: "con_x", Connector: "unknown", Major: 1}
	for slot, want := range map[string]string{
		"default": "The broker sends it only to https://auth.example.com:8443/token and https://jira.example.com/rest/api/2/, " +
			"and also sends it to https://files.example.com/ for files.",
		"app": "The broker sends it only to https://login.example.com/token.",
	} {
		if got := secretAsk(rec, destination, slot); got != want {
			t.Errorf("%s: %q, want %q", slot, got, want)
		}
	}
	if got := secretAsk(rec, nil, "default"); got != "" {
		t.Errorf("no servers: %q", got)
	}
}
