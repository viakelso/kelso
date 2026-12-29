package outbound

import (
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// TestCredentialHostCarveOut: Slack's upload URLs (files.slack.com/upload/, cred: none) lie inside its inject
// download host (files.slack.com); the narrower cred: none entry wins, so the token never reaches an upload URL,
// while the download host keeps it.
func TestCredentialHostCarveOut(t *testing.T) {
	entry := func(host, prefix string) brokerlocal.FenceEntry {
		return brokerlocal.FenceEntry{Scheme: "https", Host: host, PathPrefix: prefix}
	}
	f := fileHosts{
		fence:    []brokerlocal.FenceEntry{entry("slack.com", "/api/")},
		declared: []brokerlocal.FenceEntry{entry("files.slack.com", "/"), entry("files.slack.com", "/upload/")},
		hosts: []manifest.FileHost{
			{ID: "slack-files", Host: "files.slack.com", Cred: manifest.CredInject, Slot: "default"},
			{ID: "slack-upload", Host: "files.slack.com", PathPrefix: "/upload/", Cred: manifest.CredNone, Slot: "default"},
		},
		slot: "default",
	}
	for u, want := range map[string]bool{
		"https://slack.com/api/files.completeUploadExternal":     true,
		"https://files.slack.com/files-pri/T1-F1/download/a.pdf": true,
		"https://files.slack.com/upload/v1/ticket":               false,
		"https://files.slack.com/uploads":                        true, // not under /upload/
		"https://example.com/upload/v1/ticket":                   false,
	} {
		tg, err := netguard.ParseURL(u)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.credentialHost(tg); got != want {
			t.Errorf("%s: credential %v, want %v", u, got, want)
		}
	}
}
