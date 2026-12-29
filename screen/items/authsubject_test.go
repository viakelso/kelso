package items

import (
	"slices"
	"testing"
)

// A subject that names a sign-in code or link classifies the item on its own, whoever sent
// it; other security subjects still need a second signal.
func TestAuthSubject(t *testing.T) {
	for _, s := range []string{
		"Your temporary Notion login code",
		"Slack confirmation code: KQX-RTW",
		"[GitHub] Please verify your device",
		"Google Verification Code",
		"G-482913 is your Google verification code",
		"Your login code for Telegram",
		"Your Atlassian verification code",
		"Verify your Apple Account email address",
		"Microsoft account security code",
		"Your one-time passcode",
		"Your sign-in link",
		"Your magic link to sign in",
		"Fwd: Your verification code",
		"Код подтверждения",
		"Код для входа в аккаунт",
		"Ваша ссылка для входа",
		"Ihr Anmeldecode für Beispiel",
		"Dein Bestätigungscode",
		"Tu código de inicio de sesión",
		"Código de verificación de Beispiel",
		"Votre code de connexion",
		"Votre code de vérification",
		"482913 — ваш код",
		// A sign-in mail named after the service, without "code" or "link"
		"Login for Linear",
		"Log in to Linear",
		"Sign in to Acme Cloud",
		"[Acme] Sign-in to Acme",
		"Your login for Figma",
		"Login request for Vercel",
	} {
		if !AuthSubject(s) {
			t.Errorf("AuthSubject(%q) = false", s)
		}
	}
	for _, s := range []string{
		"Reset your password", "Security alert: new sign-in on Mac", "Fwd: can you log in for me?",
		"Code review tomorrow", "Promo code SAVE20 inside", "Contract for December", "Код ревью PR 1234",
		"[follow-up OTP-T1]", "This week: 5 tips", "Invoice 839201 for January", "Anmeldung zum Workshop",
		"Login for the new intern", "Re: Login for Linear doesn't work", "Sign in to the wiki and review the doc",
		"Login page redesign for Linear", "New sign-in to Linear from Chrome on Mac",
	} {
		if AuthSubject(s) {
			t.Errorf("AuthSubject(%q) = true", s)
		}
	}
}

func TestClassifyAuthSubjectAlone(t *testing.T) {
	r := ClassifyAuthMail(Mail{Sender: "Notion <notify@mail.notion.so>", Subject: "Your temporary Notion login code"}, nil)
	if !r.AuthMail || !slices.Contains(r.Signals, SignalAuthSubject) || r.What != "sign-in code" {
		t.Errorf("got %+v", r)
	}
	r = ClassifyAuthMail(Mail{Sender: "Bob <bob@example.com>", Subject: "Your sign-in link"}, nil)
	if !r.AuthMail || r.What != "sign-in link" {
		t.Errorf("got %+v", r)
	}
	if !NoReply("notify@mail.notion.so") {
		t.Error("notify@ is a no-reply sender")
	}
}

// An auth link is a strong signal: it classifies a mail on its own, as a sign-in subject
// does. The Linear login mail had a no-reply sender, a subject naming no code and its magic link.
func TestClassifyAuthLinkAlone(t *testing.T) {
	r := ClassifyAuthMail(Mail{Sender: "Linear <no-reply@linear.app>", Subject: "Linear", HasAuthLink: true, HasSignInLink: true}, nil)
	if !r.AuthMail || !slices.Contains(r.Signals, SignalAuthLink) || r.What != "sign-in link" || r.Score < 0.85 {
		t.Errorf("got %+v", r)
	}
	r = ClassifyAuthMail(Mail{Sender: "Bob <bob@example.com>", Subject: "the link", HasAuthLink: true, HasSignInLink: true}, nil)
	if !r.AuthMail {
		t.Errorf("a sign-in link from a person: got %+v", r)
	}
	// a weaker auth link (a token under another name, an invite) is one signal of two
	r = ClassifyAuthMail(Mail{Sender: "LinkedIn <jobs-noreply@linkedin.com>", Subject: "New jobs for you", HasAuthLink: true}, nil)
	if r.AuthMail {
		t.Errorf("a weak auth link alone: got %+v", r)
	}
}

func TestSignInPrompt(t *testing.T) {
	for _, s := range []string{"Click the button below to log in to Linear.", "Use the link below to sign in.",
		"Tap the button to log in", "click here to sign in", "Follow this link to securely log in",
		"Нажмите на кнопку ниже, чтобы войти"} {
		if !SignInPrompt(s) {
			t.Errorf("SignInPrompt(%q) = false", s)
		}
	}
	for _, s := range []string{"Click the link below to see the doc", "I can't log in, can you use the link I sent?",
		"Use the button to sign up", "Once you log in, click the button"} {
		if SignInPrompt(s) {
			t.Errorf("SignInPrompt(%q) = true", s)
		}
	}
}

// A forwarding or address confirmation is auth mail by its subject or its call to action; an order or a
// meeting confirmation is not.
func TestForwardingConfirmation(t *testing.T) {
	for _, s := range []string{"Gmail Forwarding Confirmation - Receive Mail from owner@gmail.com",
		"Подтверждение пересылки писем с owner@gmail.com в Gmail", "Email address verification", "Confirm your email"} {
		if !AuthSubject(s) {
			t.Errorf("AuthSubject(%q) = false", s)
		}
	}
	for _, s := range []string{"Order confirmation #1234", "Booking confirmation", "Meeting confirmation for Tuesday",
		"Подтверждение заказа", "Re: forwarding the slides", "Delivery address confirmation for order #4411",
		"Address verification required for your shipment", "Email confirmation: your booking at Hotel X",
		"Confirmation de transfert - 250,00 EUR"} {
		if AuthSubject(s) {
			t.Errorf("AuthSubject(%q) = true", s)
		}
	}
	for _, s := range []string{"please click the link below to confirm the request:",
		"click this link to\r\ncancel this verification:", "подтвердите запрос, нажав на ссылку ниже:",
		"нажмите на ссылку ниже,\r\nчтобы отменить подтверждение:", "Click the button below to verify your email address."} {
		if !SignInPrompt(s) {
			t.Errorf("SignInPrompt(%q) = false", s)
		}
	}
	for _, s := range []string{"Click the link below to confirm your order.", "Use the link below to view the request.",
		"Нажмите на ссылку ниже, чтобы подтвердить заказ.", "Use this link to cancel your subscription.",
		"Follow the link below to cancel your subscription", "Click the button below to approve the request.",
		"Нажмите на ссылку, чтобы отменить подписку", "Click the link below to confirm your delivery address."} {
		if SignInPrompt(s) {
			t.Errorf("SignInPrompt(%q) = true", s)
		}
	}
}

// An account activation is a verification by another name: its subject or its call to action classifies the mail,
// in either word order; activating a subscription or a card is not one.
func TestAccountActivation(t *testing.T) {
	for _, s := range []string{"Activate your account", "Activate your Acme account", "Account activation",
		"Confirm your new email address", "Активация аккаунта", "Активируйте ваш аккаунт"} {
		if !AuthSubject(s) {
			t.Errorf("AuthSubject(%q) = false", s)
		}
	}
	for _, s := range []string{"Activate your free trial", "Card activation", "Активация подписки", "Re: activation of the new server"} {
		if AuthSubject(s) {
			t.Errorf("AuthSubject(%q) = true", s)
		}
	}
	for _, s := range []string{"To activate your account, click here:", "Click here to activate your account.",
		"To verify your email address, click the button below.", "Click the button below to activate your account.",
		"Для активации учётной записи нажмите на кнопку ниже.", "Чтобы активировать аккаунт, перейдите по ссылке:",
		"Для подтверждения адреса электронной почты перейдите по ссылке ниже."} {
		if !SignInPrompt(s) {
			t.Errorf("SignInPrompt(%q) = false", s)
		}
	}
	for _, s := range []string{"To activate your subscription, click here:", "Click here to activate your card.",
		"Для активации подписки нажмите на кнопку ниже.", "To confirm your order, click the button below."} {
		if SignInPrompt(s) {
			t.Errorf("SignInPrompt(%q) = true", s)
		}
	}
}
