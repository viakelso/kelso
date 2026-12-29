package detectors

import (
	"strings"
	"testing"

	"viakelso.com/kelso/screen/normalize"
)

// Codes of real sign-in mails, standing alone on their own line next to "code",
// "login", "verify" or "sign in" words, in letters of any case, digits or dashed groups; and words next to an OTP
// keyword that are not codes.
func TestOTPsLiveRerun2(t *testing.T) {
	for _, c := range []struct {
		text string
		want []string
	}{
		// A Notion-style login mail, the code alone on its line
		{"Your temporary Notion login code\n\nEnter this code to sign in:\n\nQmZtRw\n\nNever share this code with anyone.", []string{"QmZtRw"}},
		{"Here is your login code:\n\nqmztrwkx\n\nNever share this code with anyone.", []string{"qmztrwkx"}},
		{"Use this temporary code to continue:\n\n  hXkQpz  \n\nIt expires soon.", []string{"hXkQpz"}},
		{"Your confirmation code is below — enter it in your open browser window.\n\nKQX-RTW\n\nIf you didn't request this, ignore it.", []string{"KQX-RTW"}},
		{"Use this code to sign in to Linear:\n\nTQPW-8KZN\n\nThis code expires in 15 minutes.", []string{"TQPW-8KZN"}},
		{"Apple Account\n\nVerification code\n\n482913\n\nTo verify your email address, enter this code.", []string{"482913"}},
		{"Your login code:\n51827\nDo not give this code to anyone, even if they say they are from Telegram!", []string{"51827"}},
		{"Введите этот код, чтобы войти:\n\nhXkQpzW\n\nНикому его не сообщайте.", []string{"hXkQpzW"}},
		{"Verwenden Sie diesen Code, um sich anzumelden:\n\nTRZ-KWQ\n\nGeben Sie den Code an niemanden weiter.", []string{"TRZ-KWQ"}},
		{"Introduce este código para iniciar sesión:\n\nmQzTwX\n\nNo compartas este código con nadie.", []string{"mQzTwX"}},
		{"Saisissez ce code pour vous connecter :\n\nPwQzKm\n\nNe partagez jamais ce code.", []string{"PwQzKm"}},
		{"Ваш код подтверждения:\n\n482 913\n\nНикому его не сообщайте.", []string{"482 913"}},
		// negatives: a signature, a greeting or a plain word alone on a line near "code"
		{"The code review moved to Friday.\n\nAlice", nil},
		{"Code freeze starts Monday.\n\nThanks\n\nCarol", nil},
		{"Can you sign in and check the build?\n\nregards\n\nbob", nil},
		{"Please verify the release notes.\n\nDeployment\n\nThe code is in main.", nil},
		// A dashed word pair next to an OTP keyword is not a code; only the code goes
		{"[follow-up OTP-T1] your code is 482913", []string{"482913"}},
		{"[follow-up OTP-T1]", nil},
		{"the follow-up otp mail", nil},
	} {
		nt := normalize.Normalize(c.text, normalize.Options{})
		var got []string
		for _, sp := range OTPs(nt.S) {
			s, e := nt.Span(sp.Start, sp.End)
			got = append(got, c.text[s:e])
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("OTPs(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

// A sign-in link labelled as one ("Sign in with Magic Link: <url>") is an auth link even when the URL is a tracking
// redirect that names no auth action.
func TestAuthLinksLabelled(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{"Sign in with Magic Link: https://email.mail.example.so/c/eJxNkM1OwzAQhJ8mvhWt1-skPvgQCvT", true},
		{"Or sign in with this link\nhttps://link.example.com/ls/click?upn=u001.Ab12Cd34Ef", true},
		{"Войти по ссылке: https://click.example.ru/r/AbCdEf123", true},
		{"Mit diesem Link anmelden: https://click.example.de/r/AbCdEf123", true},
		{"Inicia sesión con este enlace: https://click.example.es/r/AbCdEf123", true},
		{"Se connecter avec ce lien : https://click.example.fr/r/AbCdEf123", true},
		{"Log in: https://click.example.com/r/AbCdEf123", true},
		{"Sign in here (https://click.example.com/r/AbCdEf123)", true},
		{"Click https://click.example.com/r/AbCdEf123 to sign in", true},
		{"Open https://click.example.com/r/AbCdEf123 to verify your email.", true},
		{"Please sign in to the wiki and read https://wiki.example.com/page/AbCdEf123", false},
		{"See https://example.com/docs/login-howto for how to sign in", false},
		{"Read the changelog: https://example.com/blog/changelog", false},
		{"Unsubscribe: https://news.example.com/u/AbCdEf123", false},
	} {
		if got := len(AuthLinks(c.text)) > 0; got != c.want {
			t.Errorf("AuthLinks(%q) = %v, want %v", c.text, got, c.want)
		}
	}
}

func TestOTPsLineNegativeContext(t *testing.T) {
	for _, text := range []string{"Use promo code at checkout.\n\nSAVE20\n\nSee you soon.", "Your order code:\n\nQX7R2P\n"} {
		if got := OTPs(text); len(got) != 0 {
			t.Errorf("OTPs(%q) = %v", text, got)
		}
	}
}

// Adversarial layouts of a sign-in code. Each must be found, and the look-alikes
// below must keep their text.
func TestOTPsAdversarialLayouts(t *testing.T) {
	for _, c := range []struct {
		ct, text string
		want     []string
	}{
		// digits of other scripts (NFKC leaves them as they are)
		{"", "Your verification code is ٤٨٢٩١٣", []string{"٤٨٢٩١٣"}},
		{"", "Your verification code is ४८२९१३", []string{"४८२९१३"}},
		{"", "Enter this code to sign in:\n\n۴۸۲۹۱۳\n", []string{"۴۸۲۹۱۳"}},
		// one character per table cell, or spaced apart on one line
		{"text/html", "<p>Enter this code to sign in:</p><table><tr><td>Q</td><td>m</td><td>Z</td><td>t</td><td>R</td><td>w</td></tr></table>",
			[]string{"Q</td><td>m</td><td>Z</td><td>t</td><td>R</td><td>w"}},
		{"text/html", "<p>Your login code</p><table><tr><td>4</td></tr><tr><td>8</td></tr><tr><td>2</td></tr><tr><td>9</td></tr></table>",
			[]string{"4</td></tr><tr><td>8</td></tr><tr><td>2</td></tr><tr><td>9"}},
		{"", "Enter this code to sign in:\n\nQ m Z t R w\n", []string{"Q m Z t R w"}},
		{"", "Enter this code to sign in:\n\nQMZ TRW\n", []string{"QMZ TRW"}},
		// a mixed-case code inline after a strong keyword
		{"", "Your sign-in code is QmZtRw", []string{"QmZtRw"}},
		{"", "Enter this code to sign in:\n\nCode: QmZtRw\n", []string{"QmZtRw"}},
		// other languages
		{"", "Kod logowania:\n\n482913\n", []string{"482913"}},
		{"", "Ditt engångslösenord är 482913", []string{"482913"}},
		{"", "Mã xác minh của bạn là 482913", []string{"482913"}},
		{"", "رمز التحقق الخاص بك هو 482913", []string{"482913"}},
		{"", "आपका सत्यापन कोड 482913 है", []string{"482913"}},
		{"", "Váš ověřovací kód je 482913", []string{"482913"}},
		{"", "Kode verifikasi Anda: 482913", []string{"482913"}},
		// look-alikes
		{"", "Your verification code for GitHub", nil},
		{"", "Enter the security code in WhatsApp", nil},
		{"", "Your sign-in code is Expired", nil},
		{"", "Sign in to review the code.\n\nThanks Bob\n", nil},
		{"", "Code review notes:\n\na\nb\nc\n", nil},
	} {
		nt := normalize.Normalize(c.text, normalize.Options{ContentType: c.ct})
		var got []string
		for _, sp := range OTPs(nt.S) {
			s, e := nt.Span(sp.Start, sp.End)
			got = append(got, c.text[s:e])
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("OTPs(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

// Every code of a mail goes, not only the first: a list of codes after one code word, and a
// code in quotes or brackets next to its word. A list after a word that isn't a code word stays.
func TestOTPsEveryMatch(t *testing.T) {
	for _, c := range []struct {
		text string
		want []string
	}{
		{"code 123-456 or 789-012", []string{"123-456", "789-012"}},
		{"codes 123-456 and 789-012", []string{"123-456", "789-012"}},
		{"код 482913, 771204 и 559310", []string{"482913", "771204", "559310"}},
		{"Your code «123-456», backup code «789-012».", []string{"123-456", "789-012"}},
		{`code "482913" is valid`, []string{"482913"}},
		{"code (482913)", []string{"482913"}},
		{"«482913» is your code", []string{"482913"}},
		{"order code 1234 and 5678", nil},
		{"code 482913 then we met at 1530 and 1600", []string{"482913"}},
	} {
		var got []string
		for _, sp := range OTPs(c.text) {
			got = append(got, c.text[sp.Start:sp.End])
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("OTPs(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}
