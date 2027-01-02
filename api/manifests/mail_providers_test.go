package manifests

import (
	"net/url"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

func TestMailDefaultsKeepPasswordsOutOfUnsupportedProviders(t *testing.T) {
	rows, err := MailProviders()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 8 {
		t.Fatalf("unexpected provider table size: %d", len(rows))
	}
	m, err := Get("mail", 1)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := manifest.Decode(m.JSON)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, row := range rows {
		for _, domain := range row.Domains {
			if seen[domain] {
				t.Errorf("ambiguous domain %s", domain)
			}
			seen[domain] = true
		}
		for _, raw := range []string{row.Source, row.PasswordHelpURL, row.SetupHelpURL} {
			if raw == "" {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
				t.Fatalf("unsafe help URL for %s", row.ID)
			}
		}
		if row.Source == "" {
			t.Fatalf("unsourced provider %s", row.ID)
		}
		if row.ID == "microsoft-personal" {
			if !row.PasswordUnavailable || len(row.Config) != 0 || !slices.Contains(row.Domains, "outlook.com") || !slices.Contains(row.Domains, "hotmail.com") {
				t.Fatal("Microsoft hints would invite an unsupported password probe")
			}
			continue
		}
		if row.PasswordUnavailable {
			t.Errorf("supported provider marked unavailable: %s", row.ID)
		}
		config := map[string]string{"login": "person@example.test"}
		for k, v := range row.Config {
			config[k] = v
		}
		if _, err := manifest.ResolveFence(parsed, config); err != nil {
			t.Errorf("unusable defaults for %s: %v", row.ID, err)
		}
		for _, key := range []string{"imap_tls", "smtp_tls"} {
			if !slices.Contains([]string{"implicit", "starttls"}, row.Config[key]) {
				t.Errorf("unsafe TLS default for %s", row.ID)
			}
		}
		if row.AppPassword && row.PasswordHelpURL == "" {
			t.Errorf("app password has no help: %s", row.ID)
		}
		if row.ID == "gmx" || row.ID == "gmx-com" || row.ID == "web-de" {
			if !row.IMAPMustBeEnabled || row.SetupHelpURL == "" {
				t.Errorf("missing enable-IMAP notice for %s", row.ID)
			}
		}
	}
}
