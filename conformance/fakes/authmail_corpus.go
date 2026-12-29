package fakes

// AuthMailCorpus are synthetic sign-in mails shaped like the real ones of common services (Notion, Slack, GitHub,
// Google, Telegram, Linear, Atlassian, Apple, Microsoft) and of mail in Russian, German, Spanish and French, plus
// look-alikes that must pass. No code in them was ever issued: every code and link is made up. Each case
// here must be classified as the Gmail fixtures are (10 Item classes).
var AuthMailCorpus = []GmailMessage{
	{
		ID: "c01notion", From: "Notion <notify@mail.notion.so>", To: GmailAddress,
		Subject: "Your temporary Notion login code", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Your temporary Notion login code\n\nEnter this code to sign in:\n\nQmZtRw\n\n" +
			"Never share this code with anyone, not even Notion employees.\n\n" +
			"Or, Sign in with Magic Link ( https://email.mail.notion.example/c/eJxNkM1OwzAQhJ8mvhWt1skPvgQCvT )\n\n" +
			"If you didn't try to sign in, you can safely ignore this email.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"QmZtRw"},
			AuthLinks: []string{"https://email.mail.notion.example/c/eJxNkM1OwzAQhJ8mvhWt1skPvgQCvT"}},
	},
	{
		// the same mail with a subject that says nothing: the code and the magic link classify it
		ID: "c02notionbody", From: "Notion <notify@mail.notion.so>", To: GmailAddress,
		Subject: "Notion", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Enter this code to sign in:\n\nhXkQpz\n\nNever share this code with anyone.\n\n" +
			"Sign in with Magic Link: https://email.mail.notion.example/c/eJxNkM1Ow2AQhJ8mvhWtTwQCvT",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"hXkQpz"}},
	},
	{
		ID: "c03slack", From: "Slack <no-reply@slack.com>", To: GmailAddress,
		Subject: "Slack confirmation code: KQX-RTW", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Confirm your email address\n\nYour confirmation code is below — enter it in your open browser window " +
			"and we'll help you get signed in.\n\nKQX-RTW\n\nIf you didn't request this email, there's nothing to worry about.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"KQX-RTW"}},
	},
	{
		ID: "c04github", From: "GitHub <noreply@github.com>", To: GmailAddress,
		Subject: "[GitHub] Please verify your device", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Hey alice!\n\nA sign in attempt requires further verification because we did not recognize your device. " +
			"To complete the sign in, enter the verification code on the unrecognized device.\n\n" +
			"Device: Firefox on Linux\nVerification code: 304817\n\nIf you did not attempt to sign in, change your password.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"304817"}},
	},
	{
		ID: "c05google", From: "Google <noreply@google.com>", To: GmailAddress,
		Subject: "Google Verification Code", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Google Verification Code\n\nDear Google user,\n\nWe received a request to access your Google Account " +
			"through your email address. Your Google verification code is:\n\n\n          739201\n\n\n" +
			"If you did not request this code, it is possible that someone else is trying to access the account.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"739201"}},
	},
	{
		ID: "c06telegram", From: "Telegram <noreply@telegram.org>", To: GmailAddress,
		Subject: "Your login code for Telegram", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Your login code:\n51827\nDo not give this code to anyone, even if they say they are from Telegram!",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"51827"}},
	},
	{
		ID: "c07linear", From: "Linear <notifications@linear.app>", To: GmailAddress,
		Subject: "Log in to Linear", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Use this code to sign in to Linear:\n\nTQPW-8KZN\n\nThis code expires in 15 minutes.\n\n" +
			"Or log in with this link: https://linear.example/auth/email/verify?token=Hk29Qz7LmN3pW8xT4vB6",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"TQPW-8KZN"},
			AuthLinks: []string{"https://linear.example/auth/email/verify?token=Hk29Qz7LmN3pW8xT4vB6"}},
	},
	{
		ID: "c08atlassian", From: "Atlassian <noreply@id.atlassian.com>", To: GmailAddress,
		Subject: "Your Atlassian verification code", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Use this code to verify your login:\n\nP7K2M9\n\nThis code expires in 10 minutes.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"P7K2M9"}},
	},
	{
		ID: "c09apple", From: "Apple <appleid@id.apple.com>", To: GmailAddress,
		Subject: "Verify your Apple Account email address", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Apple Account\n\nVerification code\n\n592604\n\nTo verify your email address, enter this code in " +
			"your browser.\n\nIf you didn't make this change or if you believe an unauthorised person has accessed your account, reset your password.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"592604"}},
	},
	{
		ID: "c10microsoft", From: "Microsoft account team <account-security-noreply@accountprotection.microsoft.com>", To: GmailAddress,
		Subject: "Microsoft account security code", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Microsoft account\n\nSecurity code\n\nPlease use the following security code for the Microsoft account al*****@example.com.\n\n" +
			"Security code: 8317\n\nIf you don't recognize the Microsoft account, you can click here to remove your email address from that account.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"8317"}},
	},
	{
		ID: "c11russian", From: "Пример ID <noreply@id.example.ru>", To: GmailAddress,
		Subject: "Код подтверждения", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Здравствуйте!\n\nВаш код подтверждения:\n\n482 913\n\nНикому его не сообщайте.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"482 913"}},
	},
	{
		ID: "c12russianletters", From: "Пример <robot@example.ru>", To: GmailAddress,
		Subject: "Код для входа в аккаунт", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Введите этот код, чтобы войти:\n\nhXkQpzW\n\nЕсли это были не вы, просто проигнорируйте письмо.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"hXkQpzW"}},
	},
	{
		ID: "c13german", From: "Beispiel <no-reply@beispiel.example.de>", To: GmailAddress,
		Subject: "Ihr Anmeldecode für Beispiel", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Hallo,\n\nverwenden Sie diesen Code, um sich anzumelden:\n\nTRZ-KWQ\n\nGeben Sie den Code an niemanden weiter.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"TRZ-KWQ"}},
	},
	{
		ID: "c14spanish", From: "Ejemplo <no-reply@ejemplo.example.es>", To: GmailAddress,
		Subject: "Tu código de inicio de sesión", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Hola:\n\nIntroduce este código para iniciar sesión:\n\nmQzTwX\n\nNo compartas este código con nadie.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"mQzTwX"}},
	},
	{
		ID: "c15french", From: "Societe <ne-pas-repondre@societe.example.fr>", To: GmailAddress,
		Subject: "Votre code de connexion", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Bonjour,\n\nSaisissez ce code pour vous connecter :\n\nPwQzKm\n\nNe partagez jamais ce code.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"PwQzKm"}},
	},
	{
		// a magic link behind a tracking redirect, nothing else: the subject classifies it
		ID: "c16magiclink", From: "Example <hello@app.example.com>", To: GmailAddress,
		Subject: "Your sign-in link", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Click below to sign in.\n\nSign in with Magic Link: https://link.example.com/ls/click?upn=u001.Ab12Cd34Ef56Gh",
		Expect: GmailExpect{AuthMail: true, AuthLinks: []string{"https://link.example.com/ls/click?upn=u001.Ab12Cd34Ef56Gh"}},
	},
	{
		// a code in Arabic-Indic digits, from a plain sender under a plain subject; the code
		// goes even though nothing else marks the mail
		ID: "c20arabicdigits", From: "Example <hello@example.ae>", To: GmailAddress,
		Subject: "Example account", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "مرحبا،\n\nرمز التحقق الخاص بك هو ٧٣٩٢٠١\n\nلا تشارك هذا الرمز مع أحد.",
		Expect: GmailExpect{OTPs: []string{"٧٣٩٢٠١"}},
	},
	{
		// a code spaced out one letter at a time, as an HTML mail's table cells read, under a
		// plain subject: one signal, so not auth mail, but the code goes from the body and from the snippet, which
		// flattens the body's lines
		ID: "c21spaced", From: "Example <notify@mail.example.com>", To: GmailAddress,
		Subject: "Example", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Enter this code to sign in:\n\nW k Q z P m\n\nNever share this code with anyone.",
		Expect: GmailExpect{OTPs: []string{"W k Q z P m"}},
	},
	{
		// the same with a mixed-case code alone on its line: the snippet ("sign in: QmZtRw Never") is no line
		ID: "c22snippet", From: "Example <hello@app.example.com>", To: GmailAddress,
		Subject: "Example", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Enter this code to sign in:\n\nqmztrwkx\n\nThis code expires in 10 minutes.",
		Expect: GmailExpect{OTPs: []string{"qmztrwkx"}},
	},
	// look-alikes that must pass
	{
		// Subject "Login for Linear" names no code or link, the magic link carries the
		// address and a path token and no label the link rules knew; the code and the link must still classify it
		ID: "c07blinearlogin", From: "Linear <no-reply@linear.app>", To: GmailAddress,
		Subject: "Login for Linear", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "Log in to Linear https://linear.app/auth/email/alice%40example.com/9fQk2LmZ7xR4tW8vN3bH6cJ1 " +
			"Click the link above to log in.\n\nOr enter this code:\n\nRZK-7QM\n\n" +
			"If you did not request this, you can ignore this email.",
		Expect: GmailExpect{AuthMail: true, OTPs: []string{"RZK-7QM"},
			AuthLinks: []string{"https://linear.app/auth/email/alice%40example.com/9fQk2LmZ7xR4tW8vN3bH6cJ1"}},
	},
	{
		// the same with the plain address in the path and the link on its own line
		ID: "c07clinearplain", From: "Linear <no-reply@linear.app>", To: GmailAddress,
		Subject: "Login for Linear", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "https://linear.app/auth/email/alice@example.com/Hq83ZpLx2Wn7Kc4Rv9Tb1Mf6\n\n" +
			"If you did not request this, you can ignore this email.",
		Expect: GmailExpect{AuthMail: true,
			AuthLinks: []string{"https://linear.app/auth/email/alice@example.com/Hq83ZpLx2Wn7Kc4Rv9Tb1Mf6", "Hq83ZpLx2Wn7Kc4Rv9Tb1Mf6"}},
	},
	{
		ID: "c17codereview", From: "Bob Colleague <bob@example.com>", To: GmailAddress,
		Subject: "Code review tomorrow", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "Hi,\n\nThe code review moved to Friday. Please sign in to the tracker and verify the release notes.\n\nThanks\n\nAlice",
		Expect: GmailExpect{MustKeep: []string{"The code review moved to Friday", "Alice", "Code review tomorrow"}},
	},
	{
		ID: "c18tagged", From: "Bob Colleague <bob@example.com>", To: GmailAddress,
		Subject: "[follow-up OTP-T1] plain note", Date: gmailDate, Labels: []string{"INBOX"},
		Body:   "[follow-up OTP-T1] nothing secret here.",
		Expect: GmailExpect{MustKeep: []string{"[follow-up OTP-T1] nothing secret here."}},
	},
	{
		// A password set mail; its snippet has no link or code, so a list or metadata read
		// classifies it from its sender and subject alone.
		ID: "c20atlassianreset", From: "Atlassian <noreply@id.atlassian.com>", To: GmailAddress,
		Subject: "Set your new Atlassian password", Date: gmailDate, Labels: []string{"INBOX"},
		Body: "We've received a request to set a new password for this Atlassian account: alice@example.com\n\n" +
			"Set password: https://id.atlassian.example/login/resetpassword?token=eyJraWQiOiJ0b2tlbiIsImFsZyI6\n\n" +
			"If you didn't make this request, you can ignore this email.",
		Expect: GmailExpect{AuthMail: true, AuthLinks: []string{"https://id.atlassian.example/login/resetpassword?token=eyJraWQiOiJ0b2tlbiIsImFsZyI6"}},
	},
	{
		ID: "c19promo", From: "Shop <news@shop.example.com>", To: GmailAddress,
		Subject: "Promo code SAVE20 inside", Date: gmailDate, Labels: []string{"CATEGORY_PROMOTIONS"},
		Body:    "Spring sale!\n\nUse promo code at checkout.\n\nSAVE20\n\nSee you soon.",
		Headers: [][2]string{{"List-Id", "<news.shop.example.com>"}},
		Expect:  GmailExpect{MustKeep: []string{"Spring sale!"}},
	},
}

// AuthMailCorpusMessage returns a corpus message by id.
func AuthMailCorpusMessage(id string) (GmailMessage, bool) {
	for _, m := range AuthMailCorpus {
		if m.ID == id {
			return m, true
		}
	}
	return GmailMessage{}, false
}
