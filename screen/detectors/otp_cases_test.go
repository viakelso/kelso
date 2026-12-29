package detectors

import (
	"strings"
	"testing"

	"viakelso.com/kelso/screen/normalize"
)

// Real-world cases: layouts, code shapes, languages and false friends. Each runs
// on the normalised detection copy, as the filter does.
func TestOTPsRealWorld(t *testing.T) {
	for _, c := range []struct {
		text string
		want []string
	}{
		// Layout between keyword and code
		{"Your verification code is:\n\n482913\n\nIt expires in 10 minutes.", []string{"482913"}},
		{"Your verification code is:\n\n\n          \n\t\t482913", []string{"482913"}},
		{"Google verification code\n\n\n\n\n\nYour verification code is:\n\n\n\n                    \n\n482913\n\n", []string{"482913"}},
		// shapes
		{"G-482913 is your Google verification code.", []string{"G-482913"}},
		{"Your Slack confirmation code is ABC-DEF", []string{"ABC-DEF"}},
		{"Your verification code: AB12-CD34", []string{"AB12-CD34"}},
		{"Your verification code: ABCDEF", []string{"ABCDEF"}},
		{"Your verification code is k7q9xz", []string{"k7q9xz"}},
		{"one-time code abcd1234", []string{"abcd1234"}},
		{"Your Steam Guard code: F4K2Q. Steam security code", []string{"F4K2Q"}},
		{"verification code:482913", []string{"482913"}},
		{"Code:482913", []string{"482913"}},
		{"验证码：482913", []string{"482913"}},
		{"验证码 482913，5分钟内有效", []string{"482913"}},
		{"Your verification code is 4829 1302", []string{"4829 1302"}},
		{"Your verification code is 48 29 13", []string{"48 29 13"}},
		{"Your verification code is 4-8-2-9-1-3", []string{"4-8-2-9-1-3"}},
		// Languages and the window in characters
		{"Ваш код для входа в приложение Госуслуги — 482913", []string{"482913"}},
		{"Ihr Bestätigungscode für die Anmeldung bei der Sparkasse lautet: 482913", []string{"482913"}},
		{"Пароль: 482913", []string{"482913"}},
		{"Ваш пароль для входа: 482913", []string{"482913"}},
		{"Одноразовый пароль 482913. Никому не сообщайте", []string{"482913"}},
		{"Код: 482913", []string{"482913"}},
		{"Tu código de inicio de sesión es 482913", []string{"482913"}},
		{"Su código es: 482913", []string{"482913"}},
		{"Doğrulama kodunuz: 482913", []string{"482913"}},
		{"Votre code de connexion : 482913", []string{"482913"}},
		{"Dein Code lautet 482913", []string{"482913"}},
		{"Il tuo codice è 482913", []string{"482913"}},
		// negatives
		{"Order code: 482913", nil},
		{"Error code: 5003", nil},
		{"Zip code 94103", nil},
		{"Promo code: SAVE2024", nil},
		// "Use code SUMMER20" is removed: adjacency to "code" can't tell a promo code from a sign-in code (fails safe)
		{"Booking code: QX7R2P", nil},
		{"Код ревью PR 1234", nil},
		{"Call me at +1 202 555 0143, the code review is at 12:30", nil},
		{"verification code expires 2026-01-15 at 10:30", nil},
		{"Invoice 839201 for January", nil},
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
