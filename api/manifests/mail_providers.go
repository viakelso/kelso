package manifests

import (
	_ "embed"
	"encoding/json"
)

//go:embed mail/providers.json
var mailProvidersJSON []byte

// MailProviderDefaults is a sourced form hint. It neither admits a server nor changes the connector's fence.
type MailProviderDefaults struct {
	ID                  string            `json:"id"`
	Domains             []string          `json:"domains"`
	Config              map[string]string `json:"config"`
	Source              string            `json:"source"`
	PasswordHelpURL     string            `json:"password_help_url,omitempty"`
	AppPassword         bool              `json:"app_password,omitempty"`
	PasswordUnavailable bool              `json:"password_unavailable,omitempty"`
	SetupHelpURL        string            `json:"setup_help_url,omitempty"`
	IMAPMustBeEnabled   bool              `json:"imap_must_be_enabled,omitempty"`
}

// MailProviders returns independent copies so editing one form cannot change later defaults.
func MailProviders() ([]MailProviderDefaults, error) {
	var data struct {
		CheckedOn string                 `json:"checked_on"`
		Providers []MailProviderDefaults `json:"providers"`
	}
	if err := json.Unmarshal(mailProvidersJSON, &data); err != nil {
		return nil, err
	}
	return data.Providers, nil
}
