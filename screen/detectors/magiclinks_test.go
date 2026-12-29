package detectors

import "testing"

// Magic sign-in links shaped like those of common services. Every token here is made up.
// Each must be an auth link on its own, with no label around it; the look-alikes below must not be.
func TestAuthLinksMagicLinkShapes(t *testing.T) {
	for _, c := range []struct {
		name, url string
	}{
		{"linear encoded address", "https://linear.app/auth/email/alice%40example.com/9fQk2LmZ7xR4tW8vN3bH6cJ1"},
		{"linear plain address", "https://linear.app/auth/email/alice@example.com/Hq83ZpLx2Wn7Kc4Rv9Tb1Mf6"},
		{"linear lower-case token", "https://linear.app/auth/email/alice%40example.com/qzvkmwtrhxpbnfdlsgjcyeoa"},
		{"linear code in path", "https://linear.app/auth/email/alice%40example.com/RZK-7QM"},
		{"linear code in path lower", "https://linear.app/auth/email/alice%40example.com/rzk7qm"},
		{"slack z-app", "https://app.slack.com/t/acme/login/z-app-4815162342-8675309123456-6f1e2d3c4b5a69788796a5b4c3d2e1f0"},
		{"slack bare z-app", "https://slack.com/z-app-4815162342-8675309123456-6f1e2d3c4b5a69788796a5b4c3d2e1f0"},
		{"notion", "https://www.notion.so/loginwithemail?state=Zp4KqL8wN2xR6tV&token=v02%3Aauth%3Aq9Lm3ZpX7wK2rT8nB4cV6yH1"},
		{"vercel", "https://vercel.com/confirm?email=alice%40example.com&token=X7kq2LmZ9pR4tW8vN3bH6cJ1&mode=login"},
		{"vercel lower-case", "https://vercel.com/confirm?email=alice%40example.com&token=qzvkmwtrhxpbnfdlsgjcyeoa"},
		{"figma", "https://www.figma.com/email_login/verify?token=b7Xq2LmZ9pR4tW8vN3bH6cJ1"},
		{"atlassian", "https://id.atlassian.com/login/magic-link?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.Q9mZ2pX7wK"},
		{"microsoft otc", "https://login.live.com/oauth20_remoteconnect.srf?otc=K7QM2RZP"},
		{"microsoft email login", "https://login.microsoftonline.com/common/emaillogin?flowToken=AQABAAEAAAD2Xk9q7LmZ3pW8xT4vB6&email=alice%40example.com"},
		{"google", "https://accounts.google.com/signin/continue?sarp=1&scc=1&plt=AKgnsbvQ7Lm3Zp9Xw2Kr8TnB4cV6yH1"},
	} {
		text := "Some text\n\n" + c.url + "\n\nIf you did not request this, ignore this email."
		got := AuthLinks(text)
		if len(got) != 1 || text[got[0].Start:got[0].End] != c.url {
			t.Errorf("%s: AuthLinks = %v, want the whole URL %q", c.name, got, c.url)
		}
	}
	for _, u := range []string{
		"https://linear.app/acme/issue/ENG-123/fix-the-login-button",
		"https://example.com/docs/authentication/getting-started-with-tokens",
		"https://github.com/acme/auth-service/blob/main/README.md",
		"https://example.com/blog/how-we-rebuilt-our-signin-flow",
		"https://linear.app/acme/project/authentication-overhaul-2f9a7c2e1b8d",
	} {
		if got := AuthLinks("See " + u + " today"); len(got) != 0 {
			t.Errorf("look-alike %q is an auth link: %v", u, got)
		}
	}
}

// "Log in to Linear: <url>" labels its URL; a sign-in phrase followed by other words doesn't.
func TestAuthLinksSignInToLabel(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{"Log in to Linear: https://click.example.com/r/AbCdEf123", true},
		{"Log in to Linear ( https://click.example.com/r/AbCdEf123 )", true},
		{"Sign in to Acme Cloud\nhttps://click.example.com/r/AbCdEf123", true},
		{"Please sign in to the wiki and read https://wiki.example.com/page/AbCdEf123", false},
	} {
		if got := len(AuthLinks(c.text)) > 0; got != c.want {
			t.Errorf("AuthLinks(%q) = %v, want %v", c.text, got, c.want)
		}
	}
}

// What an auth link says about its mail: a sign-in link withholds the mail on its own, a weaker one is one signal
// of two, an unsubscribe link none. Ordinary notification mail carries the last two kinds in every message.
func TestAuthLinkStrength(t *testing.T) {
	for _, c := range []struct {
		text string
		want int
	}{
		{"https://linear.app/auth/email/alice%40example.com/9fQk2LmZ7xR4tW8vN3bH6cJ1", AuthLinkSignIn},
		{"https://app.slack.com/t/acme/login/z-app-4815162342-8675309123456-6f1e2d3c4b5a69788796a5b4c3d2e1f0", AuthLinkSignIn},
		{"https://slack.com/z-app-4815162342-8675309123456-6f1e2d3c4b5a69788796a5b4c3d2e1f0", AuthLinkSignIn},
		{"https://login.live.com/oauth20_remoteconnect.srf?otc=K7QM2RZP", AuthLinkSignIn},
		{"https://vercel.com/confirm?email=alice%40example.com&token=X7kq2LmZ9pR4tW8vN3bH6cJ1&mode=login", AuthLinkSignIn},
		// redirect wrappers rate as the link they wrap
		{"https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Flinear.app%2Fauth%2Femail%2Falice%2540example.com%2F9fQk2LmZ7xR4tW8vN3bH6cJ1&data=05%7C01&reserved=0", AuthLinkSignIn},
		{"https://www.google.com/url?q=https://linear.app/auth/email/alice%2540example.com/qzvkmwtrhxpbnfdlsgjcyeoa&sa=D&usg=AOvVaw1", AuthLinkSignIn},
		// a label makes a tracking redirect a sign-in link
		{"Sign in with Magic Link: https://click.example.com/r/AbCdEf123", AuthLinkSignIn},
		// weaker: a token under another name, an invite, an OAuth page title
		{"https://www.linkedin.com/comm/jobs/view/3791234567/?trackingId=Xk3pQ9zL2mN8vB4cAbCdEf%3D%3D&midToken=AQHkL8wN2xR6tV&midSig=1abc", AuthLinkWeak},
		{"https://join.slack.com/t/acme/shared_invite/zt-2abcDEF12-Xy9KqL8wN2xR6tVaBcDeFg", AuthLinkWeak},
		{"https://example.atlassian.net/wiki/spaces/ENG/pages/123456789/OAuth+token+rotation?atlOrigin=eyJpIjoiNWRiZm", AuthLinkWeak},
		// a repository whose name holds an auth word: GitHub's commit, pull request and notification links
		{"https://github.com/acme/auth-service/commit/3f9a2b7c1d8e4f5a6b7c8d9e0f1a2b3c4d5e6f7a", AuthLinkWeak},
		{"https://github.com/acme/login-page/pull/123456", AuthLinkWeak},
		{"https://github.com/acme/auth-service/pull/12?notification_referrer_id=NT_kwDOABcDeFgHiJkLmNoPq12", AuthLinkWeak},
		{"https://app.example.com/reset-password/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", AuthLinkSignIn},
		{"https://www.figma.com/email_login/verify?token=b7Xq2LmZ9pR4tW8vN3bH6cJ1", AuthLinkSignIn},
		{"https://www.notion.so/loginwithemail?state=Zp4KqL8wN2xR6tV&token=v02%3Aauth%3Aq9Lm3ZpX7wK2rT8nB4cV6yH1", AuthLinkSignIn},
		{"https://id.atlassian.com/login/magic-link?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.Q9mZ2pX7wK", AuthLinkSignIn},
		{"https://accounts.google.com/signin/continue?sarp=1&scc=1&plt=AKgnsbvQ7Lm3Zp9Xw2Kr8TnB4cV6yH1", AuthLinkSignIn},
		{"https://login.microsoftonline.com/common/emaillogin?flowToken=AQABAAEAAAD2Xk9q7LmZ3pW8xT4vB6&email=alice%40example.com", AuthLinkSignIn},
		// none: the unsubscribe link at the foot of every GitHub notification
		{"https://github.com/notifications/unsubscribe-auth/AABCDEFGH2IJKLMNOPQRSTUVWXYZ3MNANCNFSM6AAAAAAX", AuthLinkNoSignal},
	} {
		sps := AuthLinks(c.text)
		if len(sps) != 1 {
			t.Errorf("%q: AuthLinks = %v, want one", c.text, sps)
			continue
		}
		if got := AuthLinkStrength(c.text, sps[0]); got != c.want {
			t.Errorf("%q: strength %d, want %d", c.text, got, c.want)
		}
	}
}

// A link labelled as one that confirms or cancels a request, a verification or an address (a provider's
// forwarding confirmation) is an auth link, whatever its URL says; an order confirmation's link is not.
func TestAuthLinksConfirmLabel(t *testing.T) {
	const u = "https://mail-settings.google.com/mail/vf-%5BANGjdJ9kQ2xLmZ7pR4tW8vN3%5D-Rk3Hn8Wq2Lp6Zt9Xv4Bm7"
	for _, c := range []struct {
		text string
		want bool
	}{
		{"please click the link below to confirm the request:\r\n\r\n" + u + "\r\n", true},
		{"automatically forward messages to your address, click this link to\r\ncancel this verification:\r\n" + u, true},
		{"письма на ваш адрес, подтвердите запрос, нажав на ссылку ниже:\r\n\r\n" + u, true},
		{"нажмите на ссылку ниже,\r\nчтобы отменить подтверждение:\r\n" + u, true},
		{"Verify your email address: " + u, true},
		{"Your order is confirmed. Track it here:\r\n\r\n" + u, false},
		{"Please confirm the meeting time in the doc:\r\n" + u, false},
		{"Approve this request: " + u, false},
		{"To cancel your request, visit " + u, false},
		{"Please confirm your address: " + u, false},
		{"Cancel this request " + u, false},
	} {
		if got := len(AuthLinks(c.text)) > 0; got != c.want {
			t.Errorf("AuthLinks(%q) = %v, want %v", c.text, got, c.want)
		}
	}
}
