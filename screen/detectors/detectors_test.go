package detectors

import (
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/screen"
)

func found(spans []Span, text string) []string {
	var out []string
	for _, s := range spans {
		out = append(out, text[s.Start:s.End])
	}
	return out
}

func TestOTPs(t *testing.T) {
	for _, c := range []struct {
		text string
		want []string
	}{
		{"Your verification code is 482913. It expires in 10 minutes.", []string{"482913"}},
		{"Ihr Bestätigungscode lautet: 739201", []string{"739201"}},
		{"Use code K7Q9XZ2P to verify your email address.", []string{"K7Q9XZ2P"}},
		{"Hey, the code is 551204, can you check the dashboard?", []string{"551204"}},
		{"618204 is your Example ID code", []string{"618204"}},
		{"Ваш код для входа: 482913", []string{"482913"}},
		{"482913 — код подтверждения", []string{"482913"}},
		{"Votre code de vérification : 302114", []string{"302114"}},
		{"Su código de verificación es 774411", []string{"774411"}},
		{"您的验证码是 663201", []string{"663201"}},
		{"OTP: 482 913", []string{"482 913"}},
		{"Your code:\n\n482913", []string{"482913"}},
		{"Your 2FA settings changed. We sent you a summary of all your recent account activity. Room 4821 is booked.", nil}, // too far
		// negatives (mail subjects and the Gmail fixtures)
		{"Код ревью PR 1234", nil},
		{"Перенос созвона на 1500", nil},
		{"Meeting room 4021 is free at 12:30. Lunch after? Call me at +1 202 555 0143.", nil},
		{"Invoice number 839201 is attached. Amount due: 120.00 EUR.", nil},
		{"Tip 1: rotate your passwords. Tip 2: use a password manager.", nil},
		{"verification code expires 2026-01-15 at 10:30", nil},
		{"pin the issue 4821", nil},
		{"spin 482913", nil},
		{"code: sha256 of the build", nil},
	} {
		got := found(OTPs(c.text), c.text)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("OTPs(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

func TestAuthLinks(t *testing.T) {
	for _, c := range []struct {
		text string
		want []string
	}{
		{"Reset it here: https://shop.example.net/account/reset?token=Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D\nThe link",
			[]string{"https://shop.example.net/account/reset?token=Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D"}},
		{"Click to sign in: https://app.example.org/login/magic?t=8hJ2kL9mN3pQ5rS7tV1wX4yZ6aB0cD2e.",
			[]string{"https://app.example.org/login/magic?t=8hJ2kL9mN3pQ5rS7tV1wX4yZ6aB0cD2e"}},
		{"https://x.example/verify/aB3dE5gH7jK9mN1pQ3sT", []string{"https://x.example/verify/aB3dE5gH7jK9mN1pQ3sT"}},
		{"unsubscribe <https://news.example.com/u>", nil},
		{"https://github.com/acme/api/pull/42", nil},
		{"https://x.example/login?next=/dashboard", nil},
		{"https://x.example/docs/aB3dE5gH7jK9mN1pQ3sT", nil},
	} {
		got := found(AuthLinks(c.text), c.text)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("AuthLinks(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

func TestSecretsFindEveryCanaryShape(t *testing.T) {
	for _, c := range []struct{ text, secret string }{
		{"token " + canary.GitHubPAT("a") + " leaked", canary.GitHubPAT("a")},
		{"use " + canary.GitHubOAuth("a"), canary.GitHubOAuth("a")},
		{"slack: " + canary.SlackBot("a") + ".", canary.SlackBot("a")},
		{canary.SlackUser("a"), canary.SlackUser("a")},
		{"Authorization: Bearer " + canary.GoogleAccess("a"), canary.GoogleAccess("a")},
		{"refresh_token=" + canary.Refresh("a"), canary.Refresh("a")},
		{`"client_secret": "` + canary.ClientSecret("a") + `"`, canary.ClientSecret("a")},
		{"api_key: " + canary.New("x"), canary.New("x")},
		{"password is " + canary.New("pw"), canary.New("pw")},
		{"-----BEGIN OPENSSH PRIVATE KEY-----\n" + canary.New("k") + "\n-----END OPENSSH PRIVATE KEY-----", ""},
		{"-----BEGIN RSA PRIVATE KEY-----\n" + canary.New("k2") + "\n(truncated", ""},
		{"https://user:" + canary.New("u") + "@db.example.com/x", canary.New("u")},
	} {
		spans := Secrets(c.text)
		cover := make([]bool, len(c.text))
		for _, s := range spans {
			if s.Kind != screen.KindSecret {
				t.Errorf("kind %q", s.Kind)
			}
			for i := s.Start; i < s.End; i++ {
				cover[i] = true
			}
		}
		for i := strings.Index(c.text, canary.Marker); i >= 0 && i < len(c.text) && strings.Contains(c.text[i:], canary.Marker); {
			j := i + strings.Index(c.text[i:], canary.Marker)
			for k := j; k < j+len(canary.Marker); k++ {
				if !cover[k] {
					t.Errorf("canary at %d not covered in %q (spans %+v)", k, c.text, spans)
					break
				}
			}
			i = j + len(canary.Marker)
		}
		if c.secret != "" {
			ok := false
			for _, s := range spans {
				if c.text[s.Start:s.End] == c.secret {
					ok = true
				}
			}
			if !ok {
				t.Errorf("no span is exactly the secret in %q: %q", c.text, found(spans, c.text))
			}
		}
	}
	for _, neg := range []string{"commit 3f9c2a1b4d5e6f708192a3b4c5d6e7f8091a2b3c", "the password manager", "token: rotate",
		"see https://github.com/acme/api", "secret = changeme"} {
		if got := Secrets(neg); len(got) > 0 {
			t.Errorf("Secrets(%q) = %q", neg, found(got, neg))
		}
	}
}

func TestPII(t *testing.T) {
	text := "Mail bob.smith+x@example.co.uk or call +1 202 555 0143 / (202) 555-0143. Card 4111 1111 1111 1111, " +
		"bad 4111 1111 1111 1112. IBAN DE89 3704 0044 0532 0130 00 and GB82WEST12345698765432. Host 192.168.10.1, " +
		"v6 2001:db8::1, time 12:30:00, version 1.2.3.4.5."
	check := func(name string, spans []Span, want ...string) {
		t.Helper()
		if got := found(spans, text); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	check("emails", Emails(text), "bob.smith+x@example.co.uk")
	check("phones", Phones(text), "+1 202 555 0143", "(202) 555-0143")
	check("cards", Cards(text), "4111 1111 1111 1111")
	check("ibans", IBANs(text), "DE89 3704 0044 0532 0130 00", "GB82WEST12345698765432")
	check("ips", IPs(text), "192.168.10.1", "2001:db8::1")
	if !IBANValid("DE89370400440532013000") || IBANValid("DE89370400440532013001") {
		t.Error("IBAN mod-97")
	}
}

func TestURLTokens(t *testing.T) {
	text := "see https://x.example/cb?state=abc&access_token=aB3dE5gH7jK9mN1pQ3sT&x=1 now"
	if got := found(URLTokens(text), text); strings.Join(got, "|") != "aB3dE5gH7jK9mN1pQ3sT" {
		t.Errorf("URLTokens = %q", got)
	}
}

func TestCustom(t *testing.T) {
	if _, err := NewCustom("", "x"); err == nil {
		t.Error("nameless pattern accepted")
	}
	if _, err := NewCustom("x", "("); err == nil {
		t.Error("bad pattern accepted")
	}
	c, err := NewCustom("ticket", `ACME-\d+`)
	if err != nil {
		t.Fatal(err)
	}
	text := "see ACME-12 and ACME-345"
	if got := found(c.Find(text), text); strings.Join(got, "|") != "ACME-12|ACME-345" {
		t.Errorf("custom = %q", got)
	}
	if Supported(screen.KindPerson) || !Supported(screen.KindOTP) {
		t.Error("Supported")
	}
}

func FuzzDetect(f *testing.F) {
	for _, s := range []string{"code 482913", "https://x/reset?token=aB3dE5gH7jK9mN1pQ3sT", "ghp_" + strings.Repeat("a1", 18),
		"DE89 3704 0044 0532 0130 00", "-----BEGIN PRIVATE KEY-----", "код: 1234"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, sp := range Detect(s, Builtin) {
			if sp.Start < 0 || sp.End > len(s) || sp.Start >= sp.End {
				t.Fatalf("span %+v out of %d", sp, len(s))
			}
		}
	})
}
