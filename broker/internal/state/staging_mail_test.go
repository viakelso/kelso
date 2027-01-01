package state

import (
	"maps"
	"testing"

	embedded "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

func TestMailPasswordHelpRequiresTheActualProviderServers(t *testing.T) {
	rows, err := embedded.MailProviders()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := embedded.Get("mail", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(raw.JSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		t.Run(row.ID, func(t *testing.T) {
			config := maps.Clone(row.Config)
			if config == nil {
				config = map[string]string{}
			}
			config["login"] = "person@" + row.Domains[0]
			if row.PasswordUnavailable {
				config["imap_host"] = "manual.example.test"
				if mailProvider(m, config) != "" {
					t.Fatal("manual Microsoft server acquired a password hint")
				}
				return
			}
			if got := mailProvider(m, config); got != row.ID {
				t.Fatalf("actual defaults: %s", got)
			}
			custom := maps.Clone(config)
			custom["imap_host"] = "custom.example.test"
			if mailProvider(m, custom) != "" {
				t.Fatal("a custom reading server got a provider's password advice")
			}
			custom = maps.Clone(config)
			custom["smtp_port"] = "2525"
			if mailProvider(m, custom) != "" {
				t.Fatal("a custom sending port got a provider's password advice")
			}
			delete(config, "smtp_host")
			delete(config, "smtp_port")
			delete(config, "smtp_tls")
			if got := mailProvider(m, config); got != row.ID {
				t.Fatalf("reading-only defaults: %s", got)
			}
			config["login"] = "person@custom.example.test"
			if mailProvider(m, config) != "" {
				t.Fatal("a custom domain got provider-specific password advice")
			}
		})
	}
}
