package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/manifest"
)

// kelso oauth-app setup prints the steps of the admin's OAuth app setup wizard (22 The CLI; 06 OAuth apps: the
// setup wizard): create the OAuth app at the service, give the broker its client ID and secret, then sign in to test
// it, with this gateway's exact callback URL, the scopes and the troubleshooting for the service. The steps come
// from the connector's setup guide embedded in this CLI (api/manifests), the callback URL from the gateway's
// discovery issuer when signed in. Nothing is sent or stored: the secret goes to the broker with the commands it
// prints, never through this one.
func init() {
	register(&command{
		name:    "oauth-app setup",
		summary: "Print the steps to create an OAuth app for a service and give it to the broker: callback URL, scopes, console pages, errors",
		examples: []string{
			"kelso oauth-app setup github",
			"kelso oauth-app setup slack --variant oauth_user_read",
			"kelso oauth-app setup google --connection work-gmail --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "provider", Required: true}}, Flags: []argv.Flag{
			{Name: "variant", Kind: argv.String, Help: "the kind of sign-in (default: the guide's first; the output lists the others)"},
			{Name: "connection", Kind: argv.String, Help: "a connection of this connector: its id goes in the commands (needs `kelso login`)"},
			{Name: "major", Kind: argv.Int, Help: "connector major (default: the connection's, else the newest this CLI knows)"},
		}},
		run: runOAuthAppSetup,
	})
}

// gatewayPlaceholder stands in for the gateway's address when the CLI isn't signed in to one.
const gatewayPlaceholder = "https://GATEWAY"

// oauthAppPhaseTitles are the wizard's step titles (web admin lib/oauth-wizard phaseTitles).
var oauthAppPhaseTitles = map[string]string{
	manifests.PhaseCreate: "Create the app",
	manifests.PhaseApp:    "Give the broker its client ID and secret",
	manifests.PhaseSignIn: "Sign in to test it",
}

var oauthAppPhases = []string{manifests.PhaseCreate, manifests.PhaseApp, manifests.PhaseSignIn}

// troubleTitles say in a few words what each troubleshooting entry is about (web admin troubleTitles).
var troubleTitles = map[string]string{
	"no_return":               "The service showed an error page and never came back",
	"access_denied":           "Access was not allowed",
	"redirect_uri_mismatch":   "The redirect URL doesn't match",
	"invalid_scope":           "A scope was refused",
	"unauthorized_client":     "The service doesn't know the client ID",
	"app_blocked":             "The app is blocked for this account",
	"provider_error":          "The service reported an error",
	"oauth_client_rejected":   "The client ID or secret is wrong",
	"oauth_redirect_mismatch": "The code was issued for another redirect URL",
	"oauth_code_rejected":     "The authorization code was refused",
	"request_mismatch":        "The token holds more than this variant allows",
	"account_probe_failed":    "The broker couldn't check the account",
	"scopes_missing":          "Fewer permissions were granted than needed",
	"oauth_refresh_rejected":  "The service no longer renews the sign-in",
}

// troubleFixPhase is the phase where an outcome's cause is fixed (web admin fixPhase).
func troubleFixPhase(when string) string {
	switch when {
	case "unauthorized_client", "oauth_client_rejected":
		return manifests.PhaseApp
	case "access_denied", "provider_error", "oauth_code_rejected", "request_mismatch", "account_probe_failed",
		"oauth_refresh_rejected":
		return manifests.PhaseSignIn
	default:
		return manifests.PhaseCreate
	}
}

var serviceNames = map[string]string{
	"github": "GitHub", "google": "Google", "microsoft": "Microsoft", "slack": "Slack", "linear": "Linear", "notion": "Notion", "gitlab": "GitLab",
	"atlassian": "Atlassian", "mattermost": "Mattermost", "telegram": "Telegram",
}

func serviceName(connector string) string {
	if n, ok := serviceNames[connector]; ok {
		return n
	}
	return connector
}

type oauthAppValue struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type oauthAppStep struct {
	N      int                  `json:"n"`
	Text   string               `json:"text"`
	Link   *manifests.GuideLink `json:"link,omitempty"`
	Values []oauthAppValue      `json:"values,omitempty"`
}

type oauthAppPhase struct {
	Phase string         `json:"phase"`
	Title string         `json:"title"`
	Steps []oauthAppStep `json:"steps"`
}

type oauthAppTrouble struct {
	When    string               `json:"when"`
	Title   string               `json:"title"`
	FixStep int                  `json:"fix_step"`
	Text    string               `json:"text"`
	Link    *manifests.GuideLink `json:"link,omitempty"`
}

type oauthAppVariant struct {
	Variant string `json:"variant"`
	Title   string `json:"title"`
}

type oauthAppGuide struct {
	Connector       string            `json:"connector"`
	Major           int               `json:"major"`
	Service         string            `json:"service"`
	Variant         string            `json:"variant"`
	Title           string            `json:"title"`
	Connection      string            `json:"connection,omitempty"`
	AppClientID     string            `json:"app_client_id,omitempty"`
	CallbackURL     string            `json:"callback_url"`
	Scopes          []string          `json:"scopes"`
	Phases          []oauthAppPhase   `json:"phases"`
	After           string            `json:"after,omitempty"`
	Troubleshooting []oauthAppTrouble `json:"troubleshooting"`
	OtherVariants   []oauthAppVariant `json:"other_variants,omitempty"`
}

// connectionIDOK reports whether s has the gateway's connection id format (gateway ids.Check): "con_" and 26
// characters of lower-case base32.
func connectionIDOK(s string) bool {
	rest, ok := strings.CutPrefix(s, "con_")
	if !ok || len(rest) != 26 {
		return false
	}
	for _, c := range rest {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func runOAuthAppSetup(ctx context.Context, inv *invocation) error {
	provider := inv.str("provider")
	major := 0
	if n, ok := inv.res.Values["major"].(int64); ok && inv.res.Set["major"] {
		major = int(n)
	}
	g := oauthAppGuide{Connector: provider, Service: serviceName(provider), CallbackURL: gatewayPlaceholder + "/oauth/callback"}
	origin := gatewayPlaceholder
	conn := "CONNECTION_ID"
	if s, err := inv.open(); err == nil {
		r, err := s.api().GetDiscoveryWithResponse(ctx)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		origin = strings.TrimSuffix(s.cfg.Gateway, "/")
		if r.JSON200.Issuer != nil && *r.JSON200.Issuer != "" {
			origin = strings.TrimSuffix(*r.JSON200.Issuer, "/")
		}
		if c := inv.str("connection"); c != "" {
			cr, err := s.api().GetConnectionWithResponse(ctx, c)
			if err := check(cr, err, http.StatusOK); err != nil {
				return err
			}
			v := cr.JSON200
			if v.Connector != provider {
				return clierr.Usage(fmt.Sprintf("connection %s is a %s connection, not %s", output.Clean(c), output.Clean(v.Connector), output.Clean(provider)))
			}
			if inv.res.Set["major"] && major != v.ConnectorMajor {
				return clierr.Usage(fmt.Sprintf("connection %s uses %s major %d", output.Clean(c), output.Clean(provider), v.ConnectorMajor))
			}
			if !connectionIDOK(v.Id) {
				// The id goes into commands to copy and paste into a shell: only the id format the gateway makes.
				return clierr.New("gateway_mismatch", clierr.ExitDenied, "the gateway answered a malformed connection id", "")
			}
			major, conn, g.Connection = v.ConnectorMajor, v.Id, v.Id
			if v.AppClientId != nil {
				g.AppClientID = *v.AppClientId
			}
		}
	} else if inv.str("connection") != "" {
		return err
	} else {
		inv.note("not signed in: %s stands for this gateway's address (kelso login fills it in)", gatewayPlaceholder)
	}
	if major == 0 {
		for _, m := range manifests.All() {
			if m.ID == provider && m.Major > major {
				major = m.Major
			}
		}
		if major == 0 {
			return clierr.Usage(fmt.Sprintf("this CLI knows no connector %q", output.Clean(provider)))
		}
	}
	g.Major = major
	setups, err := manifests.OAuthSetups(provider, major)
	if err != nil {
		return clierr.Usage(fmt.Sprintf("this CLI knows no connector %s major %d", output.Clean(provider), major))
	}
	if len(setups) == 0 {
		return clierr.New("no_oauth", clierr.ExitUsage, fmt.Sprintf("%s major %d has no OAuth sign-in: it takes a token", g.Service, major),
			"the connection's page in the admin shows how to get one; or set it on the broker host with kelso-broker credential set")
	}
	at := 0
	if v := inv.str("variant"); v != "" {
		at = slices.IndexFunc(setups, func(s manifests.OAuthSetup) bool { return s.Guide.Variant == v })
		if at < 0 {
			var ids []string
			for _, s := range setups {
				ids = append(ids, s.Guide.Variant)
			}
			return clierr.Usage(fmt.Sprintf("%s has no OAuth variant %q; it has %s", g.Service, output.Clean(v), strings.Join(ids, ", ")))
		}
	}
	set := setups[at]
	for i, s := range setups {
		if i != at {
			g.OtherVariants = append(g.OtherVariants, oauthAppVariant{Variant: s.Guide.Variant, Title: s.Guide.Title})
		}
	}
	gv := set.Guide
	g.Variant, g.Title, g.After, g.Scopes = gv.Variant, gv.Title, gv.After, manifest.RequestedScopes(set.Scopes)
	if g.Scopes == nil {
		g.Scopes = []string{}
	}
	g.CallbackURL = origin + "/oauth/callback"
	phaseOf := gv.Phases()
	text := func(s string) string { return strings.ReplaceAll(s, "CONNECTION_ID", conn) }
	for _, ph := range oauthAppPhases {
		p := oauthAppPhase{Phase: ph, Title: oauthAppPhaseTitles[ph], Steps: []oauthAppStep{}}
		if ph == manifests.PhaseCreate {
			p.Title += " at " + g.Service
		}
		for i, st := range gv.Steps {
			if phaseOf[i] != ph {
				continue
			}
			step := oauthAppStep{N: i + 1, Text: text(st.Text), Link: st.Link}
			switch st.Show {
			case "callback":
				step.Values = []oauthAppValue{{"This gateway's callback URL (paste it exactly)", g.CallbackURL}}
			case "origin":
				step.Values = []oauthAppValue{{"This gateway's address", origin}}
			case "scopes":
				step.Values = []oauthAppValue{{"Scopes", strings.Join(g.Scopes, " ")}}
			case "app_secret_command":
				step.Values = []oauthAppValue{
					{"On the broker host (stricter: the secret never passes through the gateway; on standard input)", "kelso-broker credential set --connection " + conn + " --slot app --kind app --client-id CLIENT_ID"},
					{"Or from here (sealed to the broker, passkey step-up; the secret on standard input)", "kelso connections credential " + conn + " --slot app --client-id CLIENT_ID"},
				}
			}
			p.Steps = append(p.Steps, step)
		}
		if ph == manifests.PhaseSignIn {
			p.Steps = append(p.Steps, oauthAppStep{N: len(gv.Steps) + 1,
				Text: "Test the sign-in: in the admin, open the connection and choose Test the sign-in in step 3; or from here, with a passkey step-up (the browser can be on any device: the service answers the gateway); or on the broker host, and open the address it prints.",
				Values: []oauthAppValue{
					{"From here", "kelso connections oauth " + conn + " --variant " + gv.Variant},
					{"On the broker host", "kelso-broker oauth start --connection " + conn + " --variant " + gv.Variant},
				}})
		}
		g.Phases = append(g.Phases, p)
	}
	g.Troubleshooting = []oauthAppTrouble{}
	for _, t := range gv.Troubleshooting {
		g.Troubleshooting = append(g.Troubleshooting, oauthAppTrouble{When: t.When, Title: troubleTitles[t.When], FixStep: slices.Index(oauthAppPhases, troubleFixPhase(t.When)) + 1, Text: t.Text, Link: t.Link})
	}
	if inv.mode == output.JSON {
		return inv.print(g, nil)
	}
	var b strings.Builder
	writeOAuthAppGuide(&b, g)
	_, err = io.WriteString(inv.env.Stdout, b.String())
	return err
}

// writeOAuthAppGuide writes the guide as the admin's wizard reads, step by step. Every string is cleaned of
// terminal escapes; the guide is this CLI's own, the connection id and the issuer the gateway's.
func writeOAuthAppGuide(w io.Writer, g oauthAppGuide) {
	c := output.Clean
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	p("Set up sign-in with %s: %s\n", c(g.Service), c(g.Title))
	p("%s major %d, variant %s", c(g.Connector), g.Major, c(g.Variant))
	if g.Connection != "" {
		p(", connection %s", c(g.Connection))
	}
	p("\n\n%s needs an OAuth app of yours before anyone can sign in. The broker keeps the secret; the gateway only relays the answer.\n", c(g.Service))
	for i, ph := range g.Phases {
		p("\nStep %d of %d: %s\n", i+1, len(g.Phases), c(ph.Title))
		if ph.Phase == manifests.PhaseApp && g.AppClientID != "" {
			p("  The broker holds client ID %s already; set it again to replace it.\n", c(g.AppClientID))
		}
		for _, st := range ph.Steps {
			p("  %d. %s\n", st.N, c(st.Text))
			if st.Link != nil {
				p("     Open: %s\n", c(st.Link.URL))
			}
			for _, v := range st.Values {
				p("     %s:\n       %s\n", c(v.Label), c(v.Value))
			}
		}
	}
	if g.After != "" {
		p("\nWhen it worked: %s\n", c(g.After))
	}
	if len(g.Troubleshooting) > 0 {
		p("\nIf something goes wrong:\n")
		for _, t := range g.Troubleshooting {
			p("  %s (%s; fix in step %d)\n    %s\n", c(t.Title), c(t.When), t.FixStep, c(t.Text))
			if t.Link != nil {
				p("    Open: %s\n", c(t.Link.URL))
			}
		}
	}
	if len(g.OtherVariants) > 0 {
		p("\nOther kinds of sign-in at %s:\n", c(g.Service))
		for _, v := range g.OtherVariants {
			p("  %s: kelso oauth-app setup %s --variant %s\n", c(v.Title), c(g.Connector), c(v.Variant))
		}
	}
}
