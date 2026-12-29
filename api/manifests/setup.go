package manifests

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"path"
)

// Setup guides (22 Screens: Connections): api/manifests/<id>/setup.yaml, generated to setup.json, tells a person how
// to get a credential for each auth variant of the connector: where to create the app, what to enter there, which
// scopes to pick, where the client id and secret are, which token to paste, and what they see afterwards. The admin
// shows it on a connection's page. It is display text only, kept apart from the manifest so it changes neither what
// the broker enforces nor the manifest digest. Every first-party connector has one that covers each of its auth
// variants (setup_test.go).

//go:embed */setup.json
var guides embed.FS

// Guide is a connector's setup guide.
type Guide struct {
	Connector string         `json:"connector"`
	Variants  []GuideVariant `json:"variants"`
}

// GuideVariant is the guide for one auth variant (manifest auth.variants[].id).
type GuideVariant struct {
	Variant string       `json:"variant"`
	Title   string       `json:"title"`
	Secret  *GuideSecret `json:"secret,omitempty"` // what the broker host's prompt asks for (SecretPrompt)
	Steps   []GuideStep  `json:"steps"`
	After   string       `json:"after,omitempty"` // what the person sees once it worked
	// Troubleshooting says, per thing that can go wrong in an OAuth variant's sign-in, what it means at this
	// service and how to fix it there (the setup wizard shows the entry for the outcome it got).
	Troubleshooting []GuideTrouble `json:"troubleshooting,omitempty"`
}

// GuideTrouble is one troubleshooting entry: When is one of GuideTroubleCodes, Text what to do (in English), Texts
// the same in other locales (manifest.Locales; any may be missing), Link the service's page to do it on.
type GuideTrouble struct {
	When  string            `json:"when"`
	Text  string            `json:"text"`
	Texts map[string]string `json:"texts,omitempty"`
	Link  *GuideLink        `json:"link,omitempty"`
}

// TextIn is the entry's text in locale (a language base such as "de"), else in English.
func (t GuideTrouble) TextIn(locale string) string {
	if s := t.Texts[locale]; s != "" {
		return s
	}
	return t.Text
}

// GuideTroubleCodes are what a troubleshooting entry can be about (06 OAuth apps: Errors the setup wizard explains):
// no_return, the service showed its own error page and never came back (a redirect URI it doesn't know, at most
// services); the reasons of a sign-in that ended at the service (gateway httpapi ProviderErrorReason); the broker's
// refusals of the code exchange (grant.RefusalOAuth*) and of the token's scopes (request_mismatch); the identity
// probe failing (account_probe_failed); scopes_missing, fewer scopes granted than asked for; and, after the
// sign-in, oauth_refresh_rejected, the service refusing to renew it (the connection's health shows the entry).
var GuideTroubleCodes = []string{
	"no_return", "access_denied", "redirect_uri_mismatch", "invalid_scope", "unauthorized_client", "app_blocked",
	"provider_error", "oauth_client_rejected", "oauth_redirect_mismatch", "oauth_code_rejected", "request_mismatch",
	"account_probe_failed", "scopes_missing", "oauth_refresh_rejected",
}

// Phases of an OAuth variant's setup wizard: create the app at the service, give the broker its client id and
// secret, then sign in (the round trip that tests it all).
const (
	PhaseCreate = "create"
	PhaseApp    = "app"
	PhaseSignIn = "sign_in"
)

// Phases returns the wizard phase of each step: the steps before the one that shows app_secret_command create the
// app, that step gives it to the broker, and the rest sign in. Nil for a variant without that step (a token).
func (v GuideVariant) Phases() []string {
	at := -1
	for i, st := range v.Steps {
		if st.Show == "app_secret_command" {
			at = i
			break
		}
	}
	if at < 0 {
		return nil
	}
	out := make([]string, len(v.Steps))
	for i := range out {
		switch {
		case i < at:
			out[i] = PhaseCreate
		case i == at:
			out[i] = PhaseApp
		default:
			out[i] = PhaseSignIn
		}
	}
	return out
}

// OAuthSetup is a connector's OAuth variant with its guide, as `kelso oauth-app setup` prints it: the guide, and
// the scopes the manifest lets the broker ask for.
type OAuthSetup struct {
	Guide  GuideVariant
	Scopes []string
}

// OAuthSetups returns the setup guides of a connector's OAuth variants (manifest auth kind oauth2), in the guide's
// order, each with its manifest scopes. Empty when the connector has none.
func OAuthSetups(connector string, major int) ([]OAuthSetup, error) {
	m, err := Get(connector, major)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Auth struct {
			Variants []struct {
				ID    string `json:"id"`
				Kind  string `json:"kind"`
				OAuth *struct {
					Scopes []string `json:"scopes"`
				} `json:"oauth"`
			} `json:"variants"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(m.JSON, &doc); err != nil {
		return nil, fmt.Errorf("manifests: %s: %w", connector, err)
	}
	g, err := Setup(connector)
	if err != nil {
		return nil, err
	}
	var out []OAuthSetup
	for _, gv := range g.Variants {
		for _, v := range doc.Auth.Variants {
			if v.ID == gv.Variant && v.Kind == "oauth2" {
				s := OAuthSetup{Guide: gv}
				if v.OAuth != nil {
					s.Scopes = append([]string(nil), v.OAuth.Scopes...)
				}
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// GuideSecret says what secret a variant needs and where to get it, for a prompt that asks for it without the guide
// at hand (kelso-broker credential set): for an OAuth variant the app's client secret, else the token.
type GuideSecret struct {
	Asks  string    `json:"asks"`  // "a GitHub personal access token (github_pat_… or ghp_…)"
	Where string    `json:"where"` // the path through the service's pages
	Link  GuideLink `json:"link"`  // the service's page to start from
}

// SecretPrompt says what a connector's credential slot holds and where to get it, from its setup guide: slot "app"
// is the OAuth variants' client secret, slot "default" a token of the other variants (several are offered with
// "or"). ok is false for any other slot, or when the guide or the manifest is missing.
func SecretPrompt(connector string, major int, slot string) (secrets []GuideSecret, ok bool) {
	m, err := Get(connector, major)
	if err != nil {
		return nil, false
	}
	var doc struct {
		Auth struct {
			Variants []struct {
				ID   string `json:"id"`
				Kind string `json:"kind"`
			} `json:"variants"`
		} `json:"auth"`
	}
	if json.Unmarshal(m.JSON, &doc) != nil {
		return nil, false
	}
	g, err := Setup(connector)
	if err != nil {
		return nil, false
	}
	kinds := map[string]string{}
	for _, v := range doc.Auth.Variants {
		kinds[v.ID] = v.Kind
	}
	for _, v := range g.Variants {
		kind, known := kinds[v.Variant]
		if !known || v.Secret == nil {
			continue
		}
		if (slot == "app") == (kind == "oauth2") && (slot == "app" || slot == "default") {
			secrets = append(secrets, *v.Secret)
		}
	}
	return secrets, len(secrets) > 0
}

// GuideStep is one step: text, optionally a link to the service's page for it, and optionally a value of this
// gateway or connection the page shows with a copy button (Show).
type GuideStep struct {
	Text string     `json:"text"`
	Link *GuideLink `json:"link,omitempty"`
	Show string     `json:"show,omitempty"` // one of GuideShows
}

// GuideLink is a link to the service's own page (https only).
type GuideLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// GuideShows are the values a step may show: the gateway's OAuth callback URL, its origin, the variant's OAuth
// scopes, and the broker host's commands for the app secret and for a token.
var GuideShows = []string{"callback", "origin", "scopes", "app_secret_command", "token_command"}

// Setup returns the setup guide of a connector.
func Setup(id string) (Guide, error) {
	b, err := guides.ReadFile(path.Join(id, "setup.json"))
	if err != nil {
		return Guide{}, fmt.Errorf("manifests: no setup guide for %s", id)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var g Guide
	if err := dec.Decode(&g); err != nil {
		return Guide{}, fmt.Errorf("manifests: setup guide %s: %w", id, err)
	}
	return g, nil
}
