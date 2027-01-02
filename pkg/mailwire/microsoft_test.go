package mailwire_test

import (
	"testing"

	"viakelso.com/kelso/pkg/mailwire"
)

func TestMicrosoft(t *testing.T) {
	for host, want := range map[string]bool{
		"outlook.com": true, "hotmail.com": true, "live.com": true, "msn.com": true, "outlook.de": true, "hotmail.de": true, "hotmail.fr": true,
		"live.co.uk": true, "hotmail.co.jp": true, "outlook.com.br": true, "firm.onmicrosoft.com": true,
		"imap-mail.outlook.com": true, "outlook.office365.com": true, "smtp.office365.com": true, "outlook.office.com": true,

		"live.example.org": false, "outlook.example.com": false, "hotmail.firm.de": false, "live.github.io": false, "mylive.com": false,
		"live-mail.de": false, "msn.de": false, "msn.example.com": false, "office.de": false, "outlook.internal": false, "outlook": false, "com": false, "": false,
	} {
		if got := mailwire.Microsoft(host); got != want {
			t.Errorf("%q: %v", host, got)
		}
	}
}
