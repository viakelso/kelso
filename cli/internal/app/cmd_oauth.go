package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// kelso connections oauth runs a connection's OAuth sign-in from the CLI (06 OAuth apps: Signing in from the CLI).
// The OAuth client is the broker, a confidential client with this gateway's https callback registered, not the CLI:
// the CLI only starts the flow (beginConnectionOAuth, passkey step-up) and hands the authorization URL to a browser,
// the system browser or one on any other device (RFC 8252 section 8.12: an external user-agent, never an embedded
// one). The service's answer goes to the gateway's callback as in the web admin, so no loopback listener is needed
// and a headless host works: the CLI prints the URL and learns the outcome by polling the flow
// (getConnectionOAuthFlow), with the result page's codes.
func init() {
	register(&command{
		name:    "connections oauth",
		summary: "Connect an account with OAuth (passkey step-up): open the service's sign-in in a browser, wait for its answer at the gateway",
		examples: []string{
			"kelso connections oauth work-github",
			"kelso connections oauth team-slack --variant oauth_user_read",
			"kelso connections oauth work-gmail --no-browser",
			"kelso connections oauth notion --slot mcp",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "variant", Kind: argv.String, Help: "the kind of sign-in, as kelso oauth-app setup lists them (default: the kind the connection has now; for a first sign-in, the connector's first)"},
			{Name: "scopes", Kind: argv.List, Help: "scopes to ask for, such as read,write (default: all of the sign-in's, from its manifest)"},
			{Name: "slot", Kind: argv.String, Help: `the credential slot to sign in to (default "default"); the slot of the connector's own MCP server (Notion's "mcp") signs in to that server, which kelso registers with by itself, or signs in to with the connection's own OAuth app when the server registers no clients (Slack's)`},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser: print the addresses (and a QR code on a terminal) to open on any device"},
		}},
		run: runConnectionsOAuth,
	})
}

// oauthPollEvery is how often the CLI asks for the outcome.
const oauthPollEvery = 2 * time.Second

// oauthWaitFallback bounds the wait when the gateway gives no expiry (an older gateway): the state's lifetime.
const oauthWaitFallback = 10 * time.Minute

type oauthOutcome struct {
	Connection   string `json:"connection"`
	Flow         string `json:"flow,omitempty"`
	Result       string `json:"result"`
	Reason       string `json:"reason,omitempty"`
	AccountLabel string `json:"account_label,omitempty"`
	AccountHost  string `json:"account_host,omitempty"`
	Title        string `json:"title"`
	Detail       string `json:"detail"`
	Warning      bool   `json:"warning,omitempty"`
	// Unreached: the server the broker couldn't reach and how, for reason endpoint_unreachable.
	Unreached string `json:"unreached,omitempty"`
	// BestEffort: the gateway had no record of the flow, and the connection's state said connected.
	BestEffort bool `json:"best_effort,omitempty"`

	connector string // for a hint
}

func runConnectionsOAuth(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id, err := inv.connectionID(ctx, s, inv.str("connection"))
	if err != nil {
		return err
	}
	// The id goes into the commands a failure's hint prints for copying into a shell.
	if !connectionIDOK(id) {
		return clierr.New("gateway_mismatch", clierr.ExitDenied, "not a connection id: "+output.Clean(id), "name the connection by its label or its con_ id")
	}
	before, err := getConnection(ctx, s, id)
	if err != nil {
		return err
	}
	body := api.BeginConnectionOAuthJSONRequestBody{}
	if v := inv.str("variant"); v != "" {
		body.Variant = &v
	}
	slot := inv.str("slot")
	kinds, present := signInKinds(before, slot)
	if body.Variant == nil && !inv.res.Set["scopes"] && present == kindUnknown && len(kinds) > 1 {
		id, err := inv.askKind(ctx, before, kinds)
		if err != nil {
			return err
		}
		body.Variant = &id
	}
	var wrongScopes error
	if l, _ := inv.res.Values["scopes"].([]string); inv.res.Set["scopes"] && len(l) > 0 {
		l, wrongScopes = signInScopes(before.Connector, before.ConnectorMajor, slot, inv.str("variant"), l)
		body.Scopes = &l
	}
	if slot != "" {
		body.Slot = &slot
	}
	begun := inv.env.Now()
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/connections/{connection}/oauth",
		map[string]string{"connection": id}, body, fmt.Sprintf("Connect an account to connection %s with OAuth", id))
	if err != nil {
		return err
	}
	r, err := s.admin().BeginConnectionOAuthWithResponse(ctx, id, &api.BeginConnectionOAuthParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		// Only the broker, whose manifest can be newer than this one, says no; the gateway doesn't pass on why.
		var p *kelso.Problem
		if wrongScopes != nil && errors.As(err, &p) && p.Refusal == grant.RefusalRequestMismatch {
			return wrongScopes
		}
		return err
	}
	u, err := url.Parse(r.JSON200.AuthorizeUrl)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		// The broker builds the URL from the manifest's https authorize endpoint: anything else is not opened.
		return clierr.New("unknown_outcome", clierr.ExitUnknownOutcome, "the gateway returned an authorization address that isn't https", "")
	}
	// A compromised gateway could send the browser to a page of its own that looks like the service's sign-in
	// (phishing for the account's password). The broker builds the address from the connector's manifest, which this
	// CLI carries too: an address on another host is refused, and one the CLI can't check is not opened by itself.
	hosts, known, mcpSignIn := authorizeHosts(before.Connector, before.ConnectorMajor, slot)
	checked := known && slices.Contains(hosts, strings.ToLower(u.Hostname()))
	if mcpSignIn && known && !checked {
		// The MCP server named its authorization server itself; the manifest can't list every host it may use.
		inv.note("warning: the MCP server's sign-in page is on %s, which the %s manifest doesn't list (%s): open it only if it is %s's",
			output.Clean(u.Hostname()), output.Clean(before.Connector), strings.Join(hosts, ", "), output.Clean(before.Connector))
	} else if known && !checked {
		return clierr.New("gateway_mismatch", clierr.ExitDenied,
			fmt.Sprintf("the gateway's sign-in address is on %s, not the %s sign-in page (%s)", output.Clean(u.Hostname()), output.Clean(before.Connector), strings.Join(hosts, ", ")),
			"don't sign in there; tell the gateway's operator")
	}
	link := u.String()
	if l := signInKindLine(kinds, present, deref(r.JSON200.Variant)); l != "" {
		inv.note("%s", l)
	}
	inv.note("%s", signInAsks(u, before, slot))
	if r.JSON200.AsksMore != nil && *r.JSON200.AsksMore {
		inv.note("It asks for more than was granted last time.")
	}
	inv.note("Sign in at %s to connect %s (%s). The service sends its answer to the gateway; this command waits for it.\n  %s",
		u.Hostname(), output.Clean(before.Label), id, link)
	if !known {
		inv.note("warning: this CLI doesn't know %s major %d, so it can't check that %s is the service's sign-in page: open it only if it is",
			output.Clean(before.Connector), before.ConnectorMajor, u.Hostname())
	}
	if inv.env.StdoutTTY || inv.env.StdinTTY {
		inv.qr(link)
	}
	if checked && !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
		_ = inv.env.OpenURL(link)
	}
	flow := ""
	if r.JSON200.Flow != nil {
		flow = *r.JSON200.Flow
	}
	deadline := inv.env.Now().Add(oauthWaitFallback)
	if r.JSON200.ExpiresAt != nil {
		deadline = *r.JSON200.ExpiresAt
	}
	o, err := inv.waitOAuth(ctx, s, id, flow, deadline, before, begun)
	if err != nil {
		return err
	}
	o.Connection, o.Flow, o.connector = id, flow, output.Clean(before.Connector)
	if o.Result == "connected" {
		if c, err := getConnection(ctx, s, id); err == nil {
			o.AccountLabel, o.AccountHost = deref(c.AccountLabel), deref(c.AccountHost)
		}
	}
	o.Title, o.Detail, o.Warning = describeOAuth(o.Result, o.Reason, o.Unreached)
	if o.Result != "connected" {
		e := clierr.New(oauthErrorCode(o), oauthExit(o.Result), o.Title+": "+o.Detail, oauthHint(o))
		if o.Result == "refused" {
			e.Refusal = o.Reason
		}
		return e
	}
	if o.Warning {
		inv.note("warning: %s. %s", o.Title, o.Detail)
	}
	if o.BestEffort {
		inv.note("note: the gateway had no record of this sign-in (an older gateway, which kept it in one instance's memory); the connection shows an account checked since it began")
	}
	return inv.print(o, nil)
}

func getConnection(ctx context.Context, s *session, id string) (*api.Connection, error) {
	r, err := s.api().GetConnectionWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, err
	}
	return r.JSON200, nil
}

// waitOAuth polls the flow until it is done or expired: while the gateway answers for the flow, only the flow
// decides; it keeps the outcome in its database, for every instance and across a restart. When it has no record (an
// older gateway gave no flow, or kept it in the memory of one instance), the connection is the best effort left: connected once it shows another account
// than before the sign-in, or a check newer than the sign-in's start (the broker probes the account when it stores
// the credential). That can't say why a sign-in failed, and a check someone ran meanwhile reads as connected.
func (inv *invocation) waitOAuth(ctx context.Context, s *session, id, flow string, deadline time.Time, before *api.Connection, begun time.Time) (oauthOutcome, error) {
	flowGone := flow == ""
	for {
		if err := inv.env.Sleep(ctx, oauthPollEvery); err != nil {
			return oauthOutcome{}, err
		}
		if !flowGone {
			r, err := s.admin().GetConnectionOAuthFlowWithResponse(ctx, id, flow)
			var p *kelso.Problem
			switch cerr := check(r, err, http.StatusOK); {
			case cerr == nil:
				switch r.JSON200.Status {
				case "done":
					o := oauthOutcome{Result: "error"}
					if r.JSON200.Result != nil {
						o.Result = *r.JSON200.Result
					}
					if r.JSON200.Reason != nil {
						o.Reason = *r.JSON200.Reason
					}
					o.Unreached = deref(r.JSON200.Detail)
					return o, nil
				case "expired":
					return oauthOutcome{}, oauthExpired()
				}
			case errors.As(cerr, &p) && p.Code == "not_found":
				flowGone = true
			case transient(cerr):
				// The gateway is restarting or busy: the flow's row outlives it; ask again until the deadline.
			default:
				return oauthOutcome{}, cerr
			}
		}
		if flowGone {
			c, err := getConnection(ctx, s, id)
			switch {
			case err == nil && signedInSince(before, c, begun):
				return oauthOutcome{Result: "connected", BestEffort: true}, nil
			case err != nil && !transient(err):
				return oauthOutcome{}, err
			}
		}
		if !inv.env.Now().Before(deadline) {
			return oauthOutcome{}, oauthExpired()
		}
	}
}

// transient reports an error worth asking again after: what the CLI would tell a script to retry later (exit 7: the
// gateway unreachable or restarting, a problem the registry marks retryable, a rate limit). Anything else ends the wait: a lost or
// revoked session, a refusal, an untrusted certificate. The HTTP client wraps every transport failure in a
// *url.Error, which is itself a net.Error and which clierr.From reads as "cannot reach the gateway" when it can't
// name the cause; the wait retries it only when the cause is a network failure, so a key store that can't sign or a
// token refresh that failed isn't retried silently for the whole wait.
func transient(err error) bool {
	var ue *url.Error
	if !errors.As(err, &ue) && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return true // the answer was cut while it was read
	}
	var p *kelso.Problem
	if errors.As(err, &p) && (p.Status == http.StatusBadGateway || p.Status == http.StatusServiceUnavailable ||
		p.Status == http.StatusGatewayTimeout) {
		return true // a proxy in front of a gateway that is restarting; the flow's row outlives it
	}
	if clierr.From(err).Exit != clierr.ExitRetry {
		return false
	}
	if ue == nil || ue.Err == nil {
		return true
	}
	var ne net.Error
	return errors.As(ue.Err, &ne) || errors.Is(ue.Err, io.EOF) || errors.Is(ue.Err, io.ErrUnexpectedEOF) ||
		errors.Is(ue.Err, context.DeadlineExceeded)
}

// signedInSince is the fallback's test: an account, and either another one than before or a check after the
// sign-in began. begun is this host's clock and the checks are the gateway's: the check must also be newer than the
// one the connection showed before, so a gateway clock ahead of this one doesn't pass off that check as new.
func signedInSince(before, c *api.Connection, begun time.Time) bool {
	if c.AccountId == nil {
		return false
	}
	if before.AccountId == nil || *before.AccountId != *c.AccountId {
		return true
	}
	since := begun
	if before.HealthCheckedAt != nil && before.HealthCheckedAt.After(since) {
		since = *before.HealthCheckedAt
	}
	return c.HealthCheckedAt != nil && c.HealthCheckedAt.After(since)
}

func oauthExpired() error {
	return clierr.New("oauth_state_unknown", clierr.ExitOther, "the sign-in expired before the service's answer reached the gateway",
		"if the service showed its own error page, kelso oauth-app setup <connector> says what it means; run the command again to retry")
}

func oauthErrorCode(o oauthOutcome) string {
	if o.Reason != "" {
		return o.Reason
	}
	return "oauth_" + o.Result
}

func oauthExit(result string) int {
	switch result {
	case "denied", "refused":
		return clierr.ExitDenied
	default:
		return clierr.ExitOther
	}
}

// oauthHint points at the setup guide's troubleshooting for the codes it explains, and at the host command for a
// shared account.
func oauthHint(o oauthOutcome) string {
	switch {
	case o.Reason == "account_pinned_elsewhere":
		return "to let this connection share the account, on the broker host: kelso-broker connection set " + o.Connection + " --allow-shared-account=true"
	case o.Reason == "host_oauth_app":
		return "tell the host of the broker pool that it is about " + o.connector + "; then run the command again"
	case troubleTitles[o.Reason] != "":
		return "kelso oauth-app setup <connector> explains " + o.Reason + " for the service and says which step fixes it"
	case o.Result == "error" && o.Reason == "internal":
		return ""
	default:
		return "run the command again to retry"
	}
}

// The texts of the web admin's lib/oauth describeOutcome, for the same codes: only known codes are explained.
var oauthRefusals = map[string]string{
	"account_pinned_elsewhere": "That account is already connected on another connection of this broker. Remove it there first, or let this connection share the account on the broker host.",
	"account_mismatch":         "The account you signed in with is not the one this connection is pinned to. Sign in with that account, or create a new connection for the other one.",
	"account_probe_failed":     "The broker could not check the account with the service. The service may be down, or the app lacks the scope the check needs.",
	"upstream_error":           "The service did not give the broker a usable answer when it exchanged the authorization code. Try again; if it stays, check the OAuth app's client id, secret and redirect URI.",
	"endpoint_unreachable":     "This is the network of the broker's host, not an answer of the service: check its name resolution, its firewall and its way out.",
	"oauth_client_rejected":    "The service refused the OAuth app's client ID or secret when the broker exchanged the code: the secret doesn't belong to that client ID, or it was reset. Enter the current client ID and secret again.",
	"host_oauth_app":           "The host of this workspace's broker pool has no OAuth app that this workspace may use here, or the service doesn't accept it. Only the host can change that.",
	"oauth_redirect_mismatch":  "The service refused the code because it was issued for another redirect URL. The OAuth app must list this gateway's callback URL exactly.",
	"oauth_code_rejected":      "The service refused the authorization code: it expired, was used already, or belongs to another sign-in. Start the sign-in again and finish it in one go.",
	"fence_violation":          "The service's token endpoint is outside the hosts the connector may reach. Nothing was sent to it.",
}

var oauthDenials = map[string]string{
	"access_denied":         "The service says access was not allowed, so nothing changed. If that was a mistake, start the sign-in again and allow access.",
	"redirect_uri_mismatch": "The service says this gateway's callback URL is not one of the OAuth app's redirect URLs. Add it to the app exactly as shown, then try again.",
	"invalid_scope":         "The service refused a scope the connector asks for. The OAuth app must allow every scope shown in the setup.",
	"unauthorized_client":   "The service doesn't accept the OAuth app's client ID for this sign-in. Check the client ID you entered against the app's page.",
	"app_blocked":           "The service blocks this OAuth app for the account: an administrator's policy, an app limited to its own organization, or a suspended app.",
	"provider_error":        "The service ended the sign-in with an error. Nothing changed.",
}

var oauthErrors = map[string]string{
	"oauth_state_unknown": "This answer from the service doesn't match a sign-in in progress: it was used already, it is older than 10 minutes, or it was not started from this gateway. Start the sign-in again.",
	"broker_unavailable":  "The broker that holds this connection is offline. Start it, then try again.",
	"rate_limited":        "Too many sign-in answers reached the gateway. Wait a minute, then try again.",
	"invalid_input":       "The service answered without an authorization code. Try again.",
	"internal":            "The gateway could not finish the sign-in. Its log has the cause.",
}

// describeOAuth is the title and text for an outcome (web admin describeOutcome). unreached is the flow's detail.
func describeOAuth(result, reason, unreached string) (title, detail string, warning bool) {
	switch result {
	case "connected":
		if reason == "scopes_missing" {
			return "Account connected, with fewer permissions than needed",
				"The broker stored the credential, but the service granted fewer scopes than the sign-in asked for, so the operations that need them will fail. Sign in again and allow every permission.", true
		}
		return "Account connected", "The broker stored the credential for this connection.", false
	case "denied":
		title = "Sign-in not allowed"
		if reason != "" && reason != "access_denied" {
			title = "The service stopped the sign-in"
		}
		if reason == "" {
			reason = "access_denied"
		}
		if detail = oauthDenials[reason]; detail == "" {
			detail = oauthDenials["provider_error"]
		}
		return title, detail, false
	case "refused":
		if detail = oauthRefusals[reason]; detail == "" {
			detail = "The broker refused the account."
		}
		if reason == "endpoint_unreachable" {
			if unreached = output.Clean(unreached); unreached == "" {
				unreached = "the service; its log names the server"
			}
			return "The broker couldn't reach the service", "The broker could not reach " + unreached + ". " + detail + " Nothing was stored.", false
		}
		if reason == "host_oauth_app" {
			return "No usable OAuth app", detail + " Nothing was stored.", false
		}
		return "The broker refused the account", detail + " Nothing was stored.", false
	default:
		if detail = oauthErrors[reason]; detail == "" {
			detail = "The gateway could not finish the sign-in."
		}
		return "Sign-in did not complete", detail, false
	}
}

// signInScopes returns the scope entries of the connector's sign-in that the typed list means, chosen as the broker
// chooses (manifest.AskedScopes; without a variant, the first that has them). When this CLI's manifest has none, it
// returns the list as typed and the error to show if the broker refuses it. The connector's MCP server has its own
// scopes, which no manifest lists.
func signInScopes(connector string, major int, slot, variant string, typed []string) ([]string, error) {
	mf, err := manifests.Get(connector, major)
	if err != nil {
		return typed, nil
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil || (slot != "" && slot == m.MCPTokenSlot()) {
		return typed, nil
	}
	var choices []string
	for _, v := range m.Auth.Variants {
		if v.OAuth == nil || (variant != "" && v.ID != variant) {
			continue
		}
		if l, ok := manifest.AskedScopes(v.OAuth.Scopes, typed); ok {
			return l, nil
		}
		choices = append(choices, v.ID+": "+manifest.ScopeChoices(v.OAuth.Scopes))
	}
	if len(choices) == 0 {
		return typed, nil // no such variant: not about scopes
	}
	return typed, clierr.New("invalid_input", clierr.ExitUsage,
		"no sign-in of "+output.Clean(connector)+" can be asked for exactly these scopes: "+output.Clean(strings.Join(typed, ",")),
		"what --scopes can be, by --variant: "+strings.Join(choices, "; "))
}

// signInAsks says what the sign-in at u asks the service for, and that this isn't what agents get: a sign-in asks for
// all rights of its kind, whatever the connection's ceiling.
func signInAsks(u *url.URL, c *api.Connection, slot string) string {
	var asked []string
	for _, p := range []string{manifest.ScopeParamScope, manifest.ScopeParamUser} {
		for _, s := range strings.FieldsFunc(u.Query().Get(p), func(r rune) bool { return r == ' ' || r == ',' }) {
			if s = shortScope(s); !slices.Contains(asked, s) {
				asked = append(asked, s)
			}
		}
	}
	text := "The sign-in names no permissions: the service decides what it grants"
	if len(asked) > 0 {
		text = "The sign-in asks for: " + output.Clean(strings.Join(asked, ", "))
	}
	if (slot == "" || slot == "default") && c.StoredCeiling != nil && c.StoredCeiling.Access == api.CeilingAccessRead {
		return text + ". Whatever it grants, kelso lets this connection only read, until its broker's operator allows more."
	}
	return text + ". Whatever it grants, kelso still limits this connection to its ceiling and your permission settings."
}

// kindUnknown is the present kind of a sign-in whose own the broker doesn't know.
const kindUnknown = "?"

// signInKind is one of the connector's kinds of sign-in: an OAuth variant of its manifest.
type signInKind struct{ id, title string }

func (k signInKind) String() string {
	if k.title == "" {
		return output.Clean(k.id)
	}
	return output.Clean(k.title) + " (" + output.Clean(k.id) + ")"
}

// signInKinds returns the connector's kinds of sign-in and the one that slot was signed in with: "" when no sign-in
// filled it or the broker reports nothing, kindUnknown when it can't tell. An MCP server's own sign-in has no kinds,
// unless it is one of the connector's with a client of its own.
func signInKinds(c *api.Connection, slot string) (kinds []signInKind, present string) {
	if slot == "" {
		slot = "default"
	}
	if c.Setup == nil {
		return nil, ""
	}
	if slot == deref(c.McpSignInSlot) && (c.CredentialSlots == nil || !slices.Contains(*c.CredentialSlots, brokerlocal.SlotMCPApp)) {
		return nil, ""
	}
	for _, v := range c.Setup.Variants {
		if v.Kind == manifest.AuthOAuth2 {
			kinds = append(kinds, signInKind{v.Variant, v.Title})
		}
	}
	if c.Credentials != nil {
		for _, s := range *c.Credentials {
			if s.Slot == slot && s.Kind == "oauth2" {
				if present = deref(s.Variant); present == "" {
					present = kindUnknown
				}
			}
		}
	}
	return kinds, present
}

// askKind asks which kind to sign in with when the present one isn't known: another could allow more than the person
// chose before, so none is chosen in advance. Without a terminal it names the option instead.
func (inv *invocation) askKind(ctx context.Context, c *api.Connection, kinds []signInKind) (string, error) {
	why := "kelso doesn't know which kind of sign-in " + output.Clean(c.Label) + " has now"
	p := inv.prompterFor(ctx, false)
	if p == nil {
		var l []string
		for _, k := range kinds {
			l = append(l, "--variant "+output.Clean(k.id)+": "+output.Clean(k.title))
		}
		return "", clierr.New("sign_in_kind_unknown", clierr.ExitUsage, why, "name the one to sign in with; "+strings.Join(l, "; "))
	}
	opts := make([]choice, len(kinds))
	for i, k := range kinds {
		opts[i] = choice{label: k.id, detail: k.title}
	}
	i, err := p.one(why+". Which one do you want?", opts, noneSelected)
	if err != nil {
		return "", err
	}
	return kinds[i].id, nil
}

// signInKindLine says which kind of sign-in is about to run and how it relates to the present one.
func signInKindLine(kinds []signInKind, present, runs string) string {
	if runs == "" || len(kinds) < 2 {
		return ""
	}
	named := func(id string) string {
		if i := slices.IndexFunc(kinds, func(k signInKind) bool { return k.id == id }); i >= 0 {
			return kinds[i].String()
		}
		return output.Clean(id)
	}
	line := "Kind of sign-in: " + named(runs)
	switch present {
	case runs:
		return line + ", the one this connection has now. Another one: --variant"
	case kindUnknown:
		return line
	case "":
		var others []string
		for _, k := range kinds {
			if k.id != runs {
				others = append(others, output.Clean(k.id))
			}
		}
		return line + ". Others, with --variant: " + strings.Join(others, ", ")
	}
	return line + ". This changes the kind: until now it is " + named(present)
}

// shortScope is a scope as people know it: Google's are addresses, whose last part is the name.
func shortScope(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return s
	}
	if p := strings.Trim(u.Path, "/"); p != "" {
		return p[strings.LastIndex(p, "/")+1:]
	}
	return u.Host
}

// authorizeHosts returns the hosts of the connector's OAuth authorize endpoints in its manifest, and whether this
// CLI carries that manifest. For the slot of the connector's own MCP server (mcp), they are the hosts of that
// server's sign-in instead; any other slot signs in with the connector's own variants.
func authorizeHosts(connector string, major int, slot string) (hosts []string, known, mcp bool) {
	m, err := manifests.Get(connector, major)
	if err != nil {
		return nil, false, false
	}
	var doc struct {
		Auth struct {
			Variants []struct {
				OAuth *struct {
					AuthorizeURL string `json:"authorize_url"`
				} `json:"oauth"`
			} `json:"variants"`
		} `json:"auth"`
		Fence map[string][]string `json:"fence"`
	}
	if json.Unmarshal(m.JSON, &doc) != nil {
		return nil, false, false
	}
	add := func(s string) {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" && !slices.Contains(hosts, strings.ToLower(u.Hostname())) {
			hosts = append(hosts, strings.ToLower(u.Hostname()))
		}
	}
	// The MCP server whose sign-in no manifest describes (manifest.MCPTokenSlot), if slot is its.
	var srv *manifest.MCP
	if mf, err := manifest.Decode(m.JSON); err == nil && slot != "" && slot == mf.MCPTokenSlot() {
		srv = mf.MCPSignInServer()
	}
	if srv != nil {
		// A vendor MCP server's own sign-in: the broker found its authorization server from the server's metadata,
		// and its token endpoint had to lie in the slot's fence. The sign-in page is expected on one of those hosts.
		add(srv.URL)
		for _, e := range append(doc.Fence[slot], doc.Fence["oauth"]...) {
			add(e)
		}
		return hosts, len(hosts) > 0, true
	}
	for _, v := range doc.Auth.Variants {
		if v.OAuth != nil {
			add(v.OAuth.AuthorizeURL)
		}
	}
	return hosts, len(hosts) > 0, false
}
