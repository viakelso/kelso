package manifests

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

type variant struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	OAuth *struct {
		Scopes []string `json:"scopes"`
	} `json:"oauth"`
}

// TestEveryConnectorHasASetupGuide: each first-party connector's guide covers exactly its auth variants, with steps
// that say something, https links, and only the values a variant of that kind has (an OAuth app's callback, scopes
// and secret command; a token's command).
func TestEveryConnectorHasASetupGuide(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range All() {
		if seen[m.ID] {
			continue
		}
		seen[m.ID] = true
		var mf struct {
			Auth struct {
				Variants []variant `json:"variants"`
			} `json:"auth"`
		}
		if err := json.Unmarshal(m.JSON, &mf); err != nil {
			t.Fatal(err)
		}
		g, err := Setup(m.ID)
		if err != nil {
			t.Errorf("%s: %v", m.ID, err)
			continue
		}
		if g.Connector != m.ID || len(g.Variants) != len(mf.Auth.Variants) {
			t.Errorf("%s: guide for %q with %d variants, the manifest has %d", m.ID, g.Connector, len(g.Variants), len(mf.Auth.Variants))
		}
		for _, v := range mf.Auth.Variants {
			i := slices.IndexFunc(g.Variants, func(gv GuideVariant) bool { return gv.Variant == v.ID })
			if i < 0 {
				t.Errorf("%s: no guide for auth variant %s", m.ID, v.ID)
				continue
			}
			gv := g.Variants[i]
			if gv.Title == "" || len(gv.Steps) == 0 || gv.After == "" {
				t.Errorf("%s/%s: a guide needs a title, steps and what the person sees after", m.ID, v.ID)
			}
			// The broker host's prompt says what it asks for and where to get it (kelso-broker credential set).
			if sec := gv.Secret; sec == nil || sec.Asks == "" || sec.Where == "" || sec.Link.Label == "" {
				t.Errorf("%s/%s: a guide says which secret the host prompt asks for, and where to get it", m.ID, v.ID)
			} else if u, err := url.Parse(sec.Link.URL); err != nil || u.Scheme != "https" || u.Host == "" {
				t.Errorf("%s/%s: secret link %q is not an https URL", m.ID, v.ID, sec.Link.URL)
			}
			oauth := v.Kind == "oauth2"
			shown := map[string]bool{}
			for _, s := range gv.Steps {
				if s.Text == "" {
					t.Errorf("%s/%s: a step without text", m.ID, v.ID)
				}
				if s.Link != nil {
					if u, err := url.Parse(s.Link.URL); err != nil || u.Scheme != "https" || u.Host == "" || s.Link.Label == "" {
						t.Errorf("%s/%s: link %+v is not a labelled https URL", m.ID, v.ID, s.Link)
					}
				}
				if s.Show == "" {
					continue
				}
				shown[s.Show] = true
				ok := slices.Contains(GuideShows, s.Show)
				switch s.Show {
				case "callback", "app_secret_command":
					ok = ok && oauth
				case "scopes": // a token variant shows the scopes of the connector's OAuth variant
					ok = ok && slices.ContainsFunc(mf.Auth.Variants, func(o variant) bool { return o.OAuth != nil && len(o.OAuth.Scopes) > 0 })
				case "token_command":
					ok = ok && !oauth
				}
				if !ok {
					t.Errorf("%s/%s: a %s variant can't show %q", m.ID, v.ID, v.Kind, s.Show)
				}
			}
			scoped := v.OAuth != nil && len(v.OAuth.Scopes) > 0 // a service may have no scopes (scope_param none)
			if oauth && (!shown["callback"] || shown["scopes"] != scoped || !shown["app_secret_command"]) {
				t.Errorf("%s/%s: an OAuth guide shows the callback URL, the scopes if there are any, and the secret command", m.ID, v.ID)
			}
			checkWizard(t, m.ID, gv, oauth, scoped)
			if !oauth && !shown["token_command"] {
				t.Errorf("%s/%s: a token guide shows the broker host's command", m.ID, v.ID)
			}
		}
	}
}

func TestSecretPromptPerSlot(t *testing.T) {
	app, ok := SecretPrompt("github", 1, "app")
	if !ok || len(app) != 1 || !strings.Contains(app[0].Asks, "client secret") {
		t.Fatalf("github app: %+v %v", app, ok)
	}
	tok, ok := SecretPrompt("github", 1, "default")
	if !ok || len(tok) != 1 || !strings.Contains(tok[0].Asks, "personal access token") || tok[0].Link.URL == "" {
		t.Fatalf("github default: %+v %v", tok, ok)
	}
	for _, c := range []struct {
		connector string
		major     int
		slot      string
	}{{"github", 1, "stream"}, {"github", 9, "default"}, {"nope", 1, "default"}} {
		if s, ok := SecretPrompt(c.connector, c.major, c.slot); ok {
			t.Errorf("%+v: %+v", c, s)
		}
	}
}

// checkWizard: an OAuth guide splits into the wizard's phases (06 OAuth apps: the setup wizard), with the app made
// before its secret is given (the callback URL among those steps), and says what to do when the sign-in goes wrong
// in the common ways: the service doesn't know the redirect URI (its own error page, or its error on the
// redirect, or its refusal of the code exchange), the client id or secret is wrong, access is denied. Every
// troubleshooting entry is about a known outcome, once, with an https link if any. A token guide has neither. Missing
// scopes are explained exactly where the service has scopes.
func checkWizard(t *testing.T, id string, gv GuideVariant, oauth, scoped bool) {
	t.Helper()
	ph := gv.Phases()
	if !oauth {
		if ph != nil || len(gv.Troubleshooting) > 0 {
			t.Errorf("%s/%s: a token guide has no wizard phases or troubleshooting", id, gv.Variant)
		}
		return
	}
	if len(ph) != len(gv.Steps) || ph[0] != PhaseCreate {
		t.Errorf("%s/%s: phases %v", id, gv.Variant, ph)
	}
	if !slices.ContainsFunc(gv.Steps[:slices.Index(ph, PhaseApp)], func(s GuideStep) bool { return s.Show == "callback" }) {
		t.Errorf("%s/%s: the callback URL is registered while the app is made, before its secret is given", id, gv.Variant)
	}
	seen := map[string]bool{}
	for _, tr := range gv.Troubleshooting {
		if !slices.Contains(GuideTroubleCodes, tr.When) || tr.Text == "" || seen[tr.When] {
			t.Errorf("%s/%s: troubleshooting entry %+v", id, gv.Variant, tr)
		}
		seen[tr.When] = true
		// Other locales' texts: only the catalogs' locales, never empty, never English's copy.
		for loc, text := range tr.Texts {
			if loc == manifest.DefaultLocale || !slices.Contains(manifest.Locales, loc) || strings.TrimSpace(text) == "" || text == tr.Text {
				t.Errorf("%s/%s: troubleshooting %s text in %q: %q", id, gv.Variant, tr.When, loc, text)
			}
		}
		if tr.Link != nil {
			if u, err := url.Parse(tr.Link.URL); err != nil || u.Scheme != "https" || u.Host == "" || tr.Link.Label == "" {
				t.Errorf("%s/%s: troubleshooting link %+v", id, gv.Variant, tr.Link)
			}
		}
	}
	for _, want := range []string{"redirect_uri_mismatch", "oauth_redirect_mismatch", "no_return", "oauth_client_rejected", "access_denied"} {
		if !seen[want] {
			t.Errorf("%s/%s: no troubleshooting for %s", id, gv.Variant, want)
		}
	}
	if seen["scopes_missing"] != scoped {
		t.Errorf("%s/%s: troubleshooting for scopes_missing %v, the variant has scopes %v", id, gv.Variant, seen["scopes_missing"], scoped)
	}
}

// OAuthSetups returns the OAuth variants' guides with their manifest scopes; a connector without one has none.
func TestOAuthSetups(t *testing.T) {
	gh, err := OAuthSetups("github", 1)
	if err != nil || len(gh) != 1 || gh[0].Guide.Variant != "oauth_app" || !slices.Equal(gh[0].Scopes, []string{"repo"}) {
		t.Fatalf("github: %+v %v", gh, err)
	}
	sl, err := OAuthSetups("slack", 1)
	if err != nil || len(sl) != 3 {
		t.Fatalf("slack: %d %v", len(sl), err)
	}
	if n, err := OAuthSetups("notion", 1); err != nil || len(n) != 1 || len(n[0].Scopes) != 0 {
		t.Fatalf("notion: %+v %v", n, err)
	}
	if n, err := OAuthSetups("telegram", 1); err != nil || len(n) != 0 {
		t.Fatalf("telegram: %+v %v", n, err)
	}
	if _, err := OAuthSetups("nope", 1); err == nil {
		t.Fatal("unknown connector")
	}
}

// TestGuideTroubleTextIn: an entry's text in a locale it has, else its English text.
func TestGuideTroubleTextIn(t *testing.T) {
	tr := GuideTrouble{When: "oauth_client_rejected", Text: "English", Texts: map[string]string{"de": "Deutsch"}}
	for loc, want := range map[string]string{"de": "Deutsch", "en": "English", "ru": "English", "": "English"} {
		if got := tr.TextIn(loc); got != want {
			t.Errorf("TextIn(%q) = %q, want %q", loc, got, want)
		}
	}
}
