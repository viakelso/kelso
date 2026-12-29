package upstream

import "testing"

// Settings.Proves is the one rule a confirmation at the provider is held to, and with per_person who may confirm
// there (ADR-0027 §1, §6).
func TestSettingsProves(t *testing.T) {
	mfa := Settings{AMRAny: []string{"mfa", "hwk"}}
	gold := Settings{ACRAny: []string{"gold"}}
	both := Settings{ACRAny: []string{"gold"}, AMRAny: []string{"hwk"}}
	for _, c := range []struct {
		name  string
		st    Settings
		acr   string
		amr   []string
		allow bool
		want  bool
	}{
		{"amr_any met", mfa, "", []string{"pwd", "mfa"}, false, true},
		{"amr_any not met", mfa, "", []string{"otp"}, false, false},
		{"no amr (a broker's sign-in)", mfa, "", nil, false, false},
		{"acr_any met", gold, "gold", nil, false, true},
		{"acr_any not met", gold, "silver", []string{"hwk"}, false, false},
		{"both met", both, "gold", []string{"hwk"}, false, true},
		{"both: one met", both, "gold", []string{"otp"}, false, false},
		{"nothing asked", Settings{}, "gold", []string{"hwk"}, false, false},
		{"nothing asked, password-only allowed", Settings{}, "", nil, true, true},
		{"a password alone", gold, "gold", []string{"pwd"}, false, false},
		{"a password alone, allowed", gold, "gold", []string{"pwd"}, true, true},
	} {
		if got := c.st.Proves(c.acr, c.amr, c.allow); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
