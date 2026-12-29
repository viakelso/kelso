package detectors

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/screen/internal/cputime"
)

// fill returns n characters of alphabet chosen deterministically from seed. The values look random enough
// for the entropy floors but are not real credentials.
func fill(alphabet string, n int, seed string) string {
	var b strings.Builder
	h := sha256.Sum256([]byte(seed))
	for i := 0; b.Len() < n; i++ {
		if i == len(h) {
			h, i = sha256.Sum256(h[:]), 0
		}
		b.WriteByte(alphabet[int(h[i])%len(alphabet)])
	}
	return b.String()
}

const (
	alnum   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	hexLow  = "0123456789abcdef"
	b64     = alnum + "+/"
	urlsafe = alnum + "_-"
)

func TestSecretsCommonFormats(t *testing.T) {
	for _, c := range []struct{ name, text, secret string }{
		{"huggingface", "HF_TOKEN=hf_" + fill(letters, 34, "hf"), "hf_" + fill(letters, 34, "hf")},
		{"digitalocean", "token dop_v1_" + fill(hexLow, 64, "do"), "dop_v1_" + fill(hexLow, 64, "do")},
		{"shopify", "X-Shopify-Access-Token: shpat_" + fill(hexLow, 32, "sh"), "shpat_" + fill(hexLow, 32, "sh")},
		{"linear", "LINEAR=lin_api_" + fill(alnum, 40, "lin"), "lin_api_" + fill(alnum, 40, "lin")},
		{"vault", "export VAULT_TOKEN=hvs." + fill(urlsafe, 90, "vault"), "hvs." + fill(urlsafe, 90, "vault")},
		{"docker", "login with dckr_pat_" + fill(urlsafe, 27, "dckr"), "dckr_pat_" + fill(urlsafe, 27, "dckr")},
		{"grafana", "glsa_" + fill(alnum, 32, "gr") + "_" + fill(hexLow, 8, "gr2"), "glsa_" + fill(alnum, 32, "gr") + "_" + fill(hexLow, 8, "gr2")},
		{"azure", "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + fill(b64, 86, "az") + "==;EndpointSuffix=core.windows.net", fill(b64, 86, "az") + "=="},
		{"mailgun", "MAILGUN key-" + fill(hexLow, 32, "mg") + " ok", "key-" + fill(hexLow, 32, "mg")},
		{"google-oauth-secret", `"client_secret":"GOCSPX-` + fill(urlsafe, 28, "gx") + `"`, "GOCSPX-" + fill(urlsafe, 28, "gx")},
		{"discord", "bot token: M" + fill(urlsafe, 23, "d1") + "." + fill(urlsafe, 6, "d2") + "." + fill(urlsafe, 27, "d3"), ""},
		{"telegram", "bot 123456789:AA" + fill(urlsafe, 33, "tg") + " here", "123456789:AA" + fill(urlsafe, 33, "tg")},
		{"twilio-auth-token", "TWILIO_ACCOUNT_SID=AC" + fill(hexLow, 32, "sid") + "\nTWILIO_AUTH_TOKEN=" + fill(hexLow, 32, "tw"), fill(hexLow, 32, "tw")},
		{"api key is hex", "your api key is " + fill(hexLow, 32, "ak"), fill(hexLow, 32, "ak")},
		{"apikey bare", "apikey " + fill(hexLow, 32, "ak2"), fill(hexLow, 32, "ak2")},
		{"password punctuation", "password: Tr0ub4dor&3xyz!", "Tr0ub4dor&3xyz!"},
		{"russian password", "пароль: K9#mq!Zr2w", "K9#mq!Zr2w"},
	} {
		t.Run(c.name, func(t *testing.T) {
			spans := Secrets(c.text)
			if len(spans) == 0 {
				t.Fatalf("no secret in %q", c.text)
			}
			if c.secret == "" {
				return
			}
			for _, s := range spans {
				if strings.Contains(c.text[s.Start:s.End], c.secret) {
					return
				}
			}
			t.Errorf("secret %q not covered: %+v", c.secret, spans)
		})
	}
}

func TestSecretsNegatives(t *testing.T) {
	for _, text := range []string{
		"the password is required",
		"Forgot your password? Reset it here.",
		"api key rotation is scheduled for Monday",
		"tokenization of the input",
		"passport number pending",
		"key-value store",
	} {
		if spans := Secrets(text); len(spans) != 0 {
			t.Errorf("%q: unexpected %+v", text, spans)
		}
	}
}

// TestSecretsLinearTime feeds hostile 1 MiB bodies and asserts a per-KB bound on the CPU time they take. CPU time
// does not grow on a loaded host; the bound is generous for the race detector, yet far below the quadratic
// behaviour it guards against.
func TestSecretsLinearTime(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const size = 1 << 20
	for name, unit := range map[string]string{
		"api_key":  "api_key=",
		"token":    "token ",
		"password": "password: ",
		"auth":     "authauthauth",
		"secret":   "secret_key " + fill(alnum, 40, "s") + " ",
		"urls":     "https://a.example/login?code=12345&token=",
	} {
		body := strings.Repeat(unit, size/len(unit))
		start := cputime.Now(t)
		Secrets(body)
		Detect(body, nil)
		if d := cputime.Since(t, start); d > 4*raceSlowdown*time.Second {
			t.Errorf("%s: %v of CPU for 1 MiB (%.1f ms/KB)", name, d, float64(d.Milliseconds())/1024)
		}
	}
}

func TestAuthLinksWithCodes(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{"Sign in: https://app.example.com/login?code=482913", true},
		{"https://app.example.com/verify?otp=482913", true},
		{"https://app.example.com/x?pin=4829", true},
		{"https://app.example.com/a#passcode=AB12CD", true},
		{"https://example.com/auth/verify/48291337", true},
		{"https://shop.example.com/cart?code=482913", false}, // "code" alone needs an auth word
		{"https://example.com/products?page=482913", false},
		{"https://example.com/login?next=/home", false},
	} {
		got := len(AuthLinks(c.text)) > 0
		if got != c.want {
			t.Errorf("%q: auth link %v, want %v", c.text, got, c.want)
		}
	}
}

func TestURLTokensRepeatedPair(t *testing.T) {
	tok := fill(alnum, 24, "rep")
	text := "https://x.example/cb?token=" + tok + "&a=1&token=" + tok
	spans := URLTokens(text)
	if len(spans) != 2 || spans[0].Start == spans[1].Start {
		t.Fatalf("spans %+v", spans)
	}
	for _, s := range spans {
		if text[s.Start:s.End] != tok {
			t.Errorf("span %q", text[s.Start:s.End])
		}
	}
}
