package items

import (
	"slices"
	"strings"
	"testing"
)

// The subject list for codes, resets, two-factor and sign-in
// alerts (Russian and English), its negatives, and the sender block list. Bank, government and
// medical sender lists are not part of the design's auth_mail class (10 Item classes); a workspace expresses them as
// value or sender rules.
func TestSecuritySubject(t *testing.T) {
	for _, s := range []string{
		"Ваш код для входа: 482913",
		"482913 — код подтверждения",
		"Your verification code",
		"Reset your password",
		"Включена двухфакторная аутентификация",
		"Security alert: new sign-in on Mac",
		"618204 is your Example ID code",
		"Your sign-in code",
		"Sign in to Example App",
		"Verify your email address",
		"Ihr Bestätigungscode",
	} {
		if !SecuritySubject(s) {
			t.Errorf("SecuritySubject(%q) = false", s)
		}
	}
	for _, s := range []string{"Contract for December", "Invoice question", "Код ревью PR 1234", "Перенос созвона на 1500",
		"This week: 5 tips", "Lunch on Friday?", "Invoice 839201 for January"} {
		if SecuritySubject(s) {
			t.Errorf("SecuritySubject(%q) = true", s)
		}
	}
}

func TestSenderListed(t *testing.T) {
	for _, c := range []struct {
		from string
		list []string
		want bool
	}{
		{"Ex <ex@old.io>", []string{"ex@old.io"}, true},
		{"Sp <a@mail.spam.example>", []string{"@spam.example"}, true},
		{"Sp <a@mail.spam.example>", []string{"spam.example"}, true},
		{"Ok <ok@old.io>", []string{"ex@old.io"}, false},
		{"x <a@notspam.example>", []string{"@spam.example"}, false},
		{"EX@OLD.IO", []string{" Ex@Old.io "}, true},
		{"no address", []string{"old.io"}, false},
		{"a@x.io", []string{""}, false},
	} {
		if got := SenderListed(c.from, c.list); got != c.want {
			t.Errorf("SenderListed(%q, %q) = %v", c.from, c.list, got)
		}
	}
	if Address("Anna Petrova <Anna@Client.Example>") != "anna@client.example" || Address("x") != "" {
		t.Error("Address")
	}
}

func TestClassifyAuthMail(t *testing.T) {
	auto := []Header{{"Auto-Submitted", "auto-generated"}}
	for _, c := range []struct {
		name    string
		m       Mail
		senders []string
		want    bool
		signals []Signal
		what    string
	}{
		{"configured sender alone", Mail{Sender: "Bank <alerts@bank.example>", Subject: "Hello"}, []string{"@bank.example"},
			true, []Signal{SignalSenderList}, "security mail"},
		{"code and automation", Mail{Sender: "a@b.example", Subject: "Hi", Headers: auto, HasOTP: true}, nil,
			true, []Signal{SignalAutomated, SignalCode}, "sign-in code"},
		{"noreply security subject and link", Mail{Sender: "noreply@app.example", Subject: "Sign in to App", HasAuthLink: true}, nil,
			true, []Signal{SignalNoReplySecurity, SignalAuthSubject, SignalAuthLink}, "sign-in link"},
		{"one signal: forwarded code", Mail{Sender: "Bob <bob@example.com>", Subject: "Fwd: can you log in for me?", HasOTP: true}, nil,
			false, []Signal{SignalCode}, "sign-in code"},
		{"one signal: newsletter", Mail{Sender: "digest@news.example.com", Subject: "5 tips", Headers: []Header{{"List-Id", "<x>"}}}, nil,
			false, []Signal{SignalAutomated}, "security mail"},
		{"auto-submitted no", Mail{Sender: "noreply@x.example", Subject: "Security alert", Headers: []Header{{"Auto-Submitted", "no"}}}, nil,
			false, []Signal{SignalNoReplySecurity}, "security mail"},
		// A password set or reset mail from a service is classified by its sender and subject alone, as a
		// list or metadata read sees it, not only once its body's reset link is read.
		{"service password reset", Mail{Sender: "Atlassian <noreply@id.atlassian.com>", Subject: "Set your new Atlassian password"}, nil,
			true, []Signal{SignalServiceReset}, "sign-in link"},
		{"reset from an identity domain", Mail{Sender: "Acme <team@id.acme.example>", Subject: "Reset your password"}, nil,
			true, []Signal{SignalServiceReset}, "sign-in link"},
		{"noreply reset", Mail{Sender: "noreply@x.example", Subject: "Reset your password"}, nil,
			true, []Signal{SignalNoReplySecurity, SignalServiceReset}, "sign-in link"},
		{"a person asks about a reset", Mail{Sender: "Bob <bob@x.example>", Subject: "Re: how do I reset my password?"}, nil,
			false, nil, "security mail"},
		{"weak link and List-Id: list mail", Mail{Sender: "jobs-noreply@linkedin.com", Subject: "New jobs for you",
			Headers: []Header{{"List-Id", "<jobs.linkedin.com>"}}, HasAuthLink: true}, nil,
			false, []Signal{SignalAutomated, SignalAuthLink}, "sign-in link"},
		{"weak link and Auto-Submitted", Mail{Sender: "a@b.example", Subject: "Hi", Headers: auto, HasAuthLink: true}, nil,
			true, []Signal{SignalAutomated, SignalAuthLink}, "sign-in link"},
		{"weak link, List-Id and a code", Mail{Sender: "a@b.example", Subject: "Hi", Headers: []Header{{"List-Id", "<x>"}},
			HasAuthLink: true, HasOTP: true}, nil,
			true, []Signal{SignalAutomated, SignalCode, SignalAuthLink}, "sign-in code"},
		{"sign-in link and List-Id", Mail{Sender: "a@b.example", Subject: "Hi", Headers: []Header{{"List-Id", "<x>"}},
			HasAuthLink: true, HasSignInLink: true}, nil,
			true, []Signal{SignalAutomated, SignalAuthLink}, "sign-in link"},
		{"security subject from a person", Mail{Sender: "bob@x.example", Subject: "New sign-in from Chrome", Headers: auto}, nil,
			false, []Signal{SignalAutomated}, "security mail"},
	} {
		r := ClassifyAuthMail(c.m, c.senders)
		if r.AuthMail != c.want || !slices.Equal(r.Signals, c.signals) || r.What != c.what {
			t.Errorf("%s: got %+v", c.name, r)
		}
	}
	if r := ClassifyAuthMail(Mail{Sender: "x <no-reply@Accounts.Example.com>"}, nil); r.Domain != "accounts.example.com" {
		t.Errorf("domain %q", r.Domain)
	}
}

// TestMailWithoutHeaders: where nothing is known of a mail's automation, a code or a reset subject is enough, and the result
// says that this is why. A newsletter's link is not, and what classifies with headers classifies as before.
func TestMailWithoutHeaders(t *testing.T) {
	for _, c := range []struct {
		name         string
		m            Mail
		want, unsure bool
		what         string
	}{
		{"a code", Mail{Sender: "a@b.example", Subject: "Hi", HasOTP: true}, true, true, "sign-in code"},
		{"a reset", Mail{Sender: "team@b.example", Subject: "Reset your password"}, true, true, "sign-in link"},
		{"a reset known without headers", Mail{Sender: "noreply@b.example", Subject: "Reset your password"}, true, false, "sign-in link"},
		{"a sign-in link", Mail{Sender: "a@b.example", Subject: "Hi", HasAuthLink: true, HasSignInLink: true}, true, false, "sign-in link"},
		{"a newsletter", Mail{Sender: "news@b.example", Subject: "5 tips", HasAuthLink: true}, false, false, "sign-in link"},
		{"a plain mail", Mail{Sender: "bob@b.example", Subject: "Lunch"}, false, false, "security mail"},
	} {
		if r := ClassifyAuthMail(c.m, nil); r.AuthMail != (c.want && !c.unsure) || r.Unsure {
			t.Errorf("%s, headers read: %+v", c.name, r)
		}
		c.m.NoHeaders = true
		if r := ClassifyAuthMail(c.m, nil); r.AuthMail != c.want || r.Unsure != c.unsure || r.What != c.what {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
}

func TestNoReply(t *testing.T) {
	for addr, want := range map[string]bool{"no-reply@x": true, "noreply@x": true, "do_not_reply@x": true, "security@x": true,
		"accounts@x": true, "bob@x": false, "noreplyer@x": false, "x": false} {
		if NoReply(addr) != want {
			t.Errorf("NoReply(%q) != %v", addr, want)
		}
	}
}

// A display name never supplies the sender's address; only exactly one strictly parsed mailbox does.
func TestAddressStrict(t *testing.T) {
	cases := map[string]string{
		"a@b.example":                                       "a@b.example",
		"Anna Petrova <Anna@Client.Example>":                "anna@client.example",
		`"Bank <security@bank.example>" <mallory@evil.net>`: "mallory@evil.net",
		`"security@bank.example" <mallory@evil.net>`:        "mallory@evil.net",
		"=?x-unknown?B?QUJD?= <a@b.example>":                "a@b.example",
		"=?UTF-8?B?QmFuaw==?= <a@b.example>":                "a@b.example",
		"Zoë <z@b.example>":                                 "z@b.example",
		"Bank <security@bank.example> <mallory@evil.net>":   "",
		"a@b.example, c@d.example":                          "",
		"group: a@b.example;":                               "",
		"Your code is 482913, from a@b.example":             "",
		"x":                                                 "",
		"":                                                  "",
		"<>":                                                "",
	}
	for in, want := range cases {
		if got := Address(in); got != want {
			t.Errorf("Address(%q) = %q, want %q", in, got, want)
		}
	}
	spoof := Mail{Sender: `"Bank <security@bank.example>" <mallory@evil.net>`, Subject: "Your verification code"}
	if SenderListed(spoof.Sender, []string{"@bank.example"}) {
		t.Error("a display name put the sender on the list")
	}
	if r := ClassifyAuthMail(spoof, []string{"@bank.example"}); r.Domain != "evil.net" {
		t.Errorf("marker domain %q", r.Domain)
	}
}

func FuzzAddress(f *testing.F) {
	f.Add(`"Bank <security@bank.example>" <mallory@evil.net>`)
	f.Add("a@b.c")
	f.Fuzz(func(t *testing.T, s string) {
		a := Address(s)
		if a != "" && (strings.Count(a, "@") < 1 || strings.ContainsAny(a, " <>\r\n") || a != strings.ToLower(a)) {
			t.Fatalf("Address(%q) = %q", s, a)
		}
	})
}

func TestResetSubjectAndIdentityDomain(t *testing.T) {
	for _, sub := range []string{"Set your new Atlassian password", "Reset your password", "Password reset request",
		"Forgot your password?", "Сброс пароля", "Create a new password for Acme", "Passwort zurücksetzen",
		"Reset your Acme password.", "Set up your password - Acme", "Choose a new password: link inside",
		"Password reset", "Password recovery for Acme", "Password change request", "Установите новый пароль",
		"Смена пароля", "Восстановление доступа", "Set your password to finish signing up",
		"[Acme] Please reset your password", "Update your password now",
		// A reset is one whatever follows (each caught on main, so never a leak).
		"Password reset requested", "Password Reset Notification", "Password reset verification code",
		"Reset your account password", "Reset your Atlassian account password", "Reset your password with this link",
		"Reset your password within 24 hours", "Change your account password now", "Set your password using this link"} {
		if !ResetSubject(sub) {
			t.Errorf("ResetSubject(%q) = false", sub)
		}
	}
	// No-reply mail that talks about passwords without carrying a reset: newsletters, product news, tips and
	// confirmations stay readable.
	for _, sub := range []string{"Passwords and the team vault: a talk", "Code review tomorrow", "Settings changed",
		"Choose a password manager that works for your team", "Create a strong password: 5 tips",
		"Change your password every 90 days? Here's why not", "Update your password policy settings",
		"New in Acme Vault: password sharing", "Your password was changed", "Password change confirmation",
		"Password setup tips for admins", "Set up your password manager extension", "Новости: парольные политики",
		"Новые парольные менеджеры", "Reset your router: password hints", "Webinar: how to recover a password manager vault"} {
		if ResetSubject(sub) {
			t.Errorf("ResetSubject(%q) = true", sub)
		}
	}
	for d, want := range map[string]bool{"id.atlassian.com": true, "accounts.google.com": true, "id.com": false,
		"atlassian.com": false, "mail.id.example": false} {
		if IdentityDomain(d) != want {
			t.Errorf("IdentityDomain(%q) != %v", d, want)
		}
	}
}
