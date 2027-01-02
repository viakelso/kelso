package app

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/gwtrust"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/termout"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// defaultScope is what `kelso login` asks for; the gateway grants at most what the user holds. A device never gets
// the session-only scopes (admin:* but admin:propose, approvals:decide, 05 Scopes), so the device flow doesn't ask
// for them. admin:propose (an admin's, 30 Agent-driven setup) only proposes changes for the person to confirm; the
// device holds it so that `kelso agent token --scope` can hand it to an agent.
const defaultScope = "ops:read ops:write catalog:read approvals:wait content:release audit:read admin:propose"

const loginLineHint = "Open Connect a CLI or agent in kelso, or copy the login line at the installer's end; it includes the gateway address and identity."

func init() {
	register(&command{
		name:    "login",
		details: loginLineHint,
		summary: "Sign in with the device flow; the token is bound to a DPoP key kept in the OS keychain or a 0600 file",
		// The first login pins the gateway identity key (trust on first use, ADR-0025) unless --gateway-identity
		// gives it. Every later connection checks that the gateway's TLS key is bound to that identity, so TLS
		// renewals need nothing; another identity is refused unless a verified rotation chain links it, or the user
		// confirms it with `kelso gateway repin` or --gateway-identity.
		examples: []string{
			"kelso login --gateway https://kelso.example.org",
			"kelso login --gateway https://kelso.example.org --gateway-identity kelso-gw:…",
			"kelso login --admin",
			"kelso login --admin --audit",
			"kelso login --admin --remote",
			"kelso login --admin --ttl 1h",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "gateway", Kind: argv.String, Help: "gateway origin, https://host[:port] (remembered); a proxy from HTTPS_PROXY must be an http:// CONNECT proxy"},
			{Name: "gateway-identity", Kind: argv.String, Help: "expected gateway identity fingerprint (kelso-gw:…) from the gateway operator; without it the first login trusts the identity it sees"},
			{Name: "tls-binding-only", Kind: argv.Bool, Help: "self-signed or private-CA gateway: skip the CA check and trust the TLS key only through the binding of --gateway-identity"},
			{Name: "scope", Kind: argv.String, Help: `scopes to ask for, space-separated (default "` + defaultScope + `"); the approver may grant fewer`},
			{Name: "admin", Kind: argv.Bool, Help: "sign in at the top level in the browser with a fresh passkey, for admin:* and approvals:decide (15 minutes unless --ttl, then back to the device's sign-in)"},
			{Name: "ttl", Kind: argv.String, Help: "with --admin: how long the admin session lasts, e.g. 1h or 8h, at most the gateway's cap (default 8h); the consent page preselects it and shows it, with --remote too"},
			{Name: "remote", Kind: argv.Bool, Help: "with --admin: the browser is on another machine (e.g. over SSH); paste the code the gateway's page shows instead of a loopback redirect"},
			{Name: "audit", Kind: argv.Bool, Help: "with --admin: also ask for admin:audit, the scope that erases audit entries; no command uses it yet (a future erase command will)"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser; print the URL only"},
			{Name: "audit-key", Kind: argv.List, Help: "the audit log keys (note verifier keys) the gateway operator gave you, to pin them without a terminal prompt"},
		}},
		run: runLogin,
	})
	register(&command{
		name:    "gateway repin",
		summary: "Trust a new gateway identity key after comparing its kelso-gw: fingerprint with the operator",
		examples: []string{
			"kelso gateway repin",
			"kelso gateway repin --expect kelso-gw:…",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "expect", Kind: argv.String, Help: "the new identity fingerprint (kelso-gw:…) as the operator gave it (needed without a terminal)"},
		}},
		run: runRepin,
	})
	register(&command{
		name:     "logout",
		summary:  "Revoke the token family at the gateway (a device's own sign-in signs the device out) and delete the local tokens",
		examples: []string{"kelso logout", "kelso logout --forget-key"},
		spec:     argv.Spec{Flags: []argv.Flag{{Name: "forget-key", Kind: argv.Bool, Help: "also delete the DPoP key"}}},
		run:      runLogout,
	})
	register(&command{
		name:     "whoami",
		summary:  "Show the signed-in principal, workspace, level and scopes",
		examples: []string{"kelso whoami", "kelso whoami --fields principal,level", "kelso whoami --admin"},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "admin", Kind: argv.Bool, Help: "show the top-level sign-in of `kelso login --admin` while it lasts"},
		}},
		run: func(ctx context.Context, inv *invocation) error {
			s, err := inv.open()
			if err != nil {
				return err
			}
			me := s.api
			if inv.flag("admin") {
				if !s.client.HasTopLevel(ctx, kelso.ResourceAPI) {
					return clierr.New("unauthenticated", clierr.ExitDenied, "there is no top-level sign-in", "run `kelso login --admin`")
				}
				me = s.admin
			}
			r, err := me().GetMeWithResponse(ctx)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			return inv.print(r.JSON200, nil)
		},
	})
	register(&command{
		name:     "config show",
		summary:  "Show where the CLI keeps its state (never the tokens)",
		examples: []string{"kelso config show", "kelso config show --json"},
		run:      runConfigShow,
	})
	register(&command{
		name:     "version",
		summary:  "Print the CLI version",
		examples: []string{"kelso version", "kelso version --json"},
		run: func(_ context.Context, inv *invocation) error {
			return inv.print(map[string]string{"version": Version}, nil)
		},
	})
}

// loginBeside is the login line for a second gateway, in a profile of its own, with what the person gave about that
// gateway: without its identity a local CA's certificate isn't trusted.
func (inv *invocation) loginBeside(gw string) string {
	words := []string{"--gateway", gw}
	if id := inv.str("gateway_identity"); id != "" {
		words = append(words, "--gateway-identity", id)
	}
	if inv.flag("tls_binding_only") {
		words = append(words, "--tls-binding-only")
	}
	if scope := inv.str("scope"); scope != "" {
		words = append(words, "--scope", scope)
	}
	return "kelso login --profile <new> " + output.Clean(shellJoin(words))
}

func runLogin(ctx context.Context, inv *invocation) error {
	lt, err := inv.loginTarget(ctx)
	if err != nil {
		return err
	}
	st := lt.store
	cfg, err := st.Load()
	if err != nil {
		return configError(err)
	}
	gw := inv.str("gateway")
	if gw != "" && lt.gateway != "" && canonicalGateway(trimBase(gw)) != canonicalGateway(lt.gateway) {
		return clierr.New("signed_in_elsewhere", clierr.ExitDenied, "profile "+lt.name+" signs in to "+lt.gateway+"; a login never moves a profile to another gateway",
			"for another gateway, create a profile: `"+inv.loginBeside(gw)+"`")
	}
	if gw == "" {
		gw = cfg.Gateway
	}
	if gw == "" {
		gw = lt.gateway
	}
	if gw == "" {
		gw = inv.env.Getenv("KELSO_GATEWAY")
	}
	if gw == "" {
		return clierr.New("usage", clierr.ExitUsage, "--gateway is required on the first login", loginLineHint)
	}
	gw = trimBase(gw)
	if err := validGatewayURL(gw); err != nil {
		return err
	}
	gw = canonicalGateway(gw)
	tokens := st.Tokens()
	_, tokErr := tokens.Load(ctx)
	signedIn := tokErr == nil
	if cfg.Gateway != "" && canonicalGateway(cfg.Gateway) != gw {
		if signedIn {
			return clierr.New("signed_in_elsewhere", clierr.ExitDenied, "signed in to another gateway ("+cfg.Gateway+")",
				"to keep that sign-in, add a profile: `"+inv.loginBeside(gw)+"`; or end it first with `kelso logout`")
		}
		// Broker pins name broker keys, not gateways, so they stay (each one's join_gid is checked at its next use).
		cfg = &config.Config{Gateway: gw, Pins: cfg.Pins}
	}
	cfg.Gateway = gw // the same gateway, now spelt canonically, so loginTrust finds its pin
	hc, identity, disc, err := inv.loginTrust(ctx, cfg, gw)
	if err != nil {
		return err
	}
	cfg.Gateway, cfg.GatewayIdentity, cfg.LegacySPKI = gw, identity, ""
	cfg.TLSBindingOnly = isHTTPS(gw) && (inv.flag("tls_binding_only") || cfg.TLSBindingOnly)
	ks := inv.keystore(st)
	key, _, err := config.LoadOrCreateKey(ks)
	if err != nil {
		return err
	}
	c, err := kelso.New(kelso.Config{BaseURL: gw, HTTPClient: hc, Key: key, Tokens: tokens, ClientID: cfg.ClientID, Now: inv.env.Now, UserAgent: "kelso-cli/" + Version, ClientName: "cli"})
	if err != nil {
		return clierr.Usage(err.Error())
	}
	if inv.flag("admin") {
		return inv.loginTop(ctx, st, cfg, ks, c, disc)
	}
	if inv.flag("audit") {
		return clierr.Usage("--audit goes with --admin: admin:audit is a top-level scope")
	}
	if inv.str("ttl") != "" {
		return clierr.Usage("--ttl goes with --admin: it is the length of the admin session")
	}
	if inv.flag("remote") {
		return clierr.Usage("--remote goes with --admin: a device sign-in already works from another machine (it shows a code to confirm in any browser)")
	}
	scope := inv.str("scope")
	if scope == "" {
		scope = defaultScope
	}
	if inv.loginNote != "" {
		inv.note("%s", inv.loginNote)
	}
	// A new sign-in replaces the device's: the gateway signs the previous one out with the agents registered under it
	// (05). Say so before the browser step, and end it only once the new one is confirmed, so a person who
	// stops there keeps both.
	var previous *kelso.Tokens
	if signedIn {
		cfgOld := kelso.Config{BaseURL: gw, HTTPClient: hc, Key: key, Tokens: tokens, ClientID: cfg.ClientID, Now: inv.env.Now,
			UserAgent: "kelso-cli/" + Version, ClientName: "cli"}
		if old, err := kelso.New(cfgOld); err == nil {
			inv.noteAgentsSignedOut(ctx, old)
		}
		if previous, err = tokens.Load(ctx); err != nil {
			previous = nil
		}
	}
	da, err := c.StartDeviceAuthorization(ctx, scope)
	if err != nil {
		return err
	}
	target := da.VerificationURI
	if da.VerificationURIComplete != "" {
		target = da.VerificationURIComplete
	}
	if !sameOrigin(target, gw) {
		return clierr.New("gateway_mismatch", clierr.ExitDenied, "the gateway sent a confirmation page on another origin", "do not sign in")
	}
	if termout.IsTerminal(inv.env.Stderr) {
		// A person reads this: the code and the page each on a line of their own, to compare or copy.
		p := termout.New(inv.env.Stderr)
		p.Section("Sign in to " + output.Clean(gw))
		p.Copy("Confirm this code:", output.Clean(da.UserCode))
		p.Copy("at:", output.Clean(target))
		p.Note("Waiting for the confirmation in the browser…")
	} else {
		inv.note("To sign in, confirm code %s at %s", output.Clean(da.UserCode), output.Clean(target))
	}
	if !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
		_ = inv.env.OpenURL(target)
	}
	if err := c.PollDeviceToken(ctx, da, inv.env.Sleep); err != nil {
		return err
	}
	if previous != nil {
		old, err := kelso.New(kelso.Config{BaseURL: gw, HTTPClient: hc, Key: key, Tokens: kelso.NewMemoryTokenStore(previous),
			ClientID: cfg.ClientID, Now: inv.env.Now, UserAgent: "kelso-cli/" + Version, ClientName: "cli"})
		if err == nil {
			err = old.Revoke(ctx)
		}
		if err != nil {
			inv.note("warning: the gateway did not confirm the revocation of the previous sign-in")
		}
	}
	if err := st.Save(cfg); err != nil {
		return err
	}
	inv.sess = &session{store: st, cfg: cfg, tokens: tokens, ks: ks, client: c}
	r, err := c.API().GetMeWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	// The audit log keys came over the connection verified above, for the workspace just signed in to.
	if err := inv.pinAfterLogin(ctx, st, cfg, disc, r.JSON200.Workspace); err != nil {
		return err
	}
	inv.note("Signed in to %s as %s", gw, output.Clean(r.JSON200.Principal))
	inv.noteGranted(scope, r.JSON200.Scopes)
	if err := inv.afterLogin(lt, gw); err != nil {
		return err
	}
	return inv.print(r.JSON200, nil)
}

// noteAgentsSignedOut names the agents registered under this device's current sign-in, and under them, which signing
// in again signs out with it. Nothing is said when there are none, or when they can't be listed (a sign-in that
// ended took its agents already).
func (inv *invocation) noteAgentsSignedOut(ctx context.Context, c *kelso.Client) {
	me, err := c.API().GetMeWithResponse(ctx)
	if check(me, err, http.StatusOK) != nil || me.JSON200.Kind != api.MeKindDevice {
		return
	}
	under := map[string]bool{me.JSON200.Principal: true}
	var all []api.Agent
	params := &api.ListAgentsParams{}
	for {
		r, err := c.API().ListAgentsWithResponse(ctx, params)
		if check(r, err, http.StatusOK) != nil {
			return
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > 10000 {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	var names []string
	for grew := true; grew; {
		grew = false
		for _, a := range all {
			if under[a.Parent] && !under[a.Id] {
				under[a.Id], grew = true, true
				names = append(names, a.Name+" ("+a.Id+")")
			}
		}
	}
	if len(names) == 0 {
		return
	}
	inv.note("Signing in again signs this device's current sign-in out once the new one is confirmed, and with it the "+
		"agents registered under it: %s. Their logins stop working. Set them up again with kelso agent token: a login of their own, "+
		"without --lent, outlives this sign-in. "+
		"To keep them, stop now (Ctrl-C) or don't confirm the code.", strings.Join(names, ", "))
}

// noteGranted says what the sign-in may do, and what it asked for but didn't get: the approver can narrow a device
// sign-in, and the gateway grants at most what the user's roles allow.
func (inv *invocation) noteGranted(asked string, granted []string) {
	inv.note("Granted: %s", output.Clean(strings.Join(granted, " ")))
	var missing []string
	for _, s := range strings.Fields(asked) {
		if !slices.Contains(granted, s) {
			missing = append(missing, s)
		}
	}
	if len(missing) > 0 {
		inv.note("Not granted: %s (narrowed at approval, or beyond your roles). Run kelso login --scope … to ask again.", output.Clean(strings.Join(missing, " ")))
	}
}

// loginTrust authenticates the gateway for `kelso login` and returns the client for the sign-in, the identity
// fingerprint to pin ("" for a loopback http gateway) and the discovery document read over the verified connection. With --gateway-identity, the gateway must have that identity
// (or a verified successor of it); otherwise a pinned identity for this gateway must still hold (a change needs a
// chain or `kelso gateway repin`); otherwise the identity is trusted on first use and its fingerprint shown.
func (inv *invocation) loginTrust(ctx context.Context, cfg *config.Config, gw string) (*http.Client, string, *discovery, error) {
	want := inv.str("gateway_identity")
	bindingOnly := inv.flag("tls_binding_only") || (cfg.Gateway == gw && cfg.TLSBindingOnly)
	if !isHTTPS(gw) {
		if want != "" || inv.flag("tls_binding_only") {
			return nil, "", nil, clierr.Usage("--gateway-identity and --tls-binding-only need an https gateway")
		}
		hc := inv.httpClient()
		d, err := inv.discover(ctx, hc, gw)
		if err != nil {
			return nil, "", nil, err
		}
		return hc, "", d, nil
	}
	p := gwtrust.Policy{BindingOnly: bindingOnly}
	switch {
	case want != "":
		gid, err := gatewayid.ParseFingerprint(want)
		if err != nil {
			return nil, "", nil, clierr.Usage("--gateway-identity must be a kelso-gw: fingerprint")
		}
		p.Pinned = gid
	case cfg.Gateway == gw && cfg.GatewayIdentity != "":
		gid, err := gatewayid.ParseFingerprint(cfg.GatewayIdentity)
		if err != nil {
			return nil, "", nil, clierr.New("config", clierr.ExitOther, "config.json has an invalid gateway_identity", "run `kelso login --gateway-identity kelso-gw:…`")
		}
		p.Pinned = gid
	case bindingOnly:
		return nil, "", nil, clierr.Usage("--tls-binding-only needs --gateway-identity: without a CA the identity can't be trusted on first use")
	default:
		p.FirstUse = true
	}
	hc, t, err := inv.gatewayClient(gw, p)
	if err != nil {
		return nil, "", nil, err
	}
	d, err := inv.discover(ctx, hc, gw)
	if err != nil {
		return nil, "", nil, err
	}
	last := t.Last()
	if last == nil {
		return nil, "", nil, clierr.New(gwtrust.CodeBindingMissing, clierr.ExitDenied, "the gateway connection was not verified", "")
	}
	d.verified = last
	// The identity the dialer pinned: on first use, the first verified connection's, which every later connection
	// of this run had to match.
	fp := gatewayid.Fingerprint(t.Pinned())
	if p.FirstUse {
		if cfg.Gateway == gw && cfg.LegacySPKI != "" &&
			subtle.ConstantTimeCompare([]byte(cfg.LegacySPKI), []byte(base64.RawURLEncoding.EncodeToString(last.SPKI))) != 1 {
			// An older CLI pinned this gateway's TLS key, and the gateway now presents another one: don't trust a
			// new identity silently.
			return nil, "", nil, clierr.New("gateway_key_changed", clierr.ExitDenied,
				"the gateway's TLS key differs from the one pinned before gateway identities, and its identity "+fp+" is not pinned yet",
				"compare the fingerprint with the gateway operator and run `kelso login --gateway-identity "+fp+"`")
		}
		inv.note("Gateway identity %s trusted on first use; compare it with the fingerprint the gateway operator gives you.", fp)
	}
	return hc, fp, d, nil
}

// discovery is what the CLI reads from /.well-known/kelso.
type discovery struct {
	Version     string          `json:"version"`
	AuditOrigin string          `json:"audit_origin"`
	PublicKeys  json.RawMessage `json:"public_keys"`
	// AuditKeysStatement is the gateway identity key's statement of the audit log keys (pkg/gatewayid), base64url.
	AuditKeysStatement string `json:"audit_keys_statement"`
	// verified is what the dialer verified on this run's connections (gwtrust): the gateway's current identity key
	// and its rotation chain. The audit keys statement must be signed by that key (auditKeysVouched). Nil over http.
	verified *gwtrust.State
}

// discover fetches /.well-known/kelso to check that the URL is a kelso gateway. Over https, hc's dialer has already
// verified the gateway's identity and TLS binding on the same connection; redirects are never followed.
func (inv *invocation) discover(ctx context.Context, hc *http.Client, gw string) (*discovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gw+"/.well-known/kelso", nil)
	if err != nil {
		return nil, clierr.Usage("invalid gateway URL")
	}
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		if e := clierr.From(err); e.Code != "internal" {
			return nil, e
		}
		return nil, clierr.New("unavailable", clierr.ExitRetry, "cannot reach the gateway", "check the URL and the network")
	}
	defer resp.Body.Close()
	var d discovery
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&d) != nil || d.Version == "" {
		return nil, clierr.New("not_a_gateway", clierr.ExitOther, "this URL does not serve a kelso gateway", "")
	}
	return &d, nil
}

// runRepin replaces the pinned gateway identity. A successor linked by a verified rotation chain is accepted (any
// connection does that too); any other identity only after the user supplies its fingerprint (--expect, or pasted
// on a terminal). Broker pins stay: they pin broker keys, and each broker's join_gid is checked at its next use.
func runRepin(ctx context.Context, inv *invocation) error {
	st, err := inv.configStore()
	if err != nil {
		return err
	}
	cfg, err := st.Load()
	if err != nil {
		return configError(err)
	}
	if cfg.Gateway == "" {
		return clierr.New("unauthenticated", clierr.ExitDenied, "no gateway configured", "run `kelso login --gateway https://…`")
	}
	if !isHTTPS(cfg.Gateway) {
		return clierr.New("no_gateway_pin", clierr.ExitDenied, "the gateway is not on https; there is no identity to pin", "")
	}
	want := inv.str("expect")
	var wantGID []byte
	if want != "" {
		if wantGID, err = gatewayid.ParseFingerprint(want); err != nil {
			return clierr.Usage("--expect must be a kelso-gw: fingerprint")
		}
	}
	// Learn the identity the gateway presents: its own binding must cover the TLS key (without a CA, only the
	// identity the user named can be checked).
	p := gwtrust.Policy{FirstUse: true}
	if cfg.TLSBindingOnly {
		if wantGID == nil {
			return clierr.New("gateway_identity_changed", clierr.ExitDenied, "this gateway is trusted through its binding only; name the new identity", "run `kelso gateway repin --expect kelso-gw:…`")
		}
		p = gwtrust.Policy{Pinned: wantGID, BindingOnly: true}
	}
	hc, t, err := inv.gatewayClient(cfg.Gateway, p)
	if err != nil {
		return err
	}
	if _, err := inv.discover(ctx, hc, cfg.Gateway); err != nil {
		return err
	}
	last := t.Last()
	if last == nil {
		return clierr.New(gwtrust.CodeBindingMissing, clierr.ExitDenied, "the gateway connection was not verified", "")
	}
	presented := t.Pinned()
	now := gatewayid.Fingerprint(presented)
	pinned, perr := gatewayid.ParseFingerprint(cfg.GatewayIdentity)
	if perr == nil && gatewayid.EqualGID(pinned, presented) {
		return inv.print(map[string]any{"gateway": cfg.Gateway, "gateway_identity": now, "changed": false}, nil)
	}
	chained := perr == nil && gatewayid.VerifyChain(pinned, last.Discovery.IdentityChain, last.Discovery.IdentityPub) == nil
	inv.note("The identity key of %s changed.\n  pinned: %s\n  now:    %s", cfg.Gateway, orNone(cfg.GatewayIdentity), now)
	switch {
	case wantGID != nil:
		if !gatewayid.EqualGID(wantGID, presented) {
			return clierr.New("gateway_mismatch", clierr.ExitDenied, "the gateway's identity does not match --expect", "do not repin; check with the operator")
		}
	case chained:
		inv.note("The pinned identity signed the new one (verified rotation chain).")
	case inv.env.StdinTTY:
		// Make the user copy the fingerprint the operator gave them, not acknowledge the one shown.
		inv.note("No rotation chain links them. Paste the fingerprint the gateway operator gives you to trust it:")
		line, err := readLineContext(ctx, inv.env.Stdin)
		if err != nil {
			return err
		}
		typed, perr := gatewayid.ParseFingerprint(strings.TrimSpace(line))
		if perr != nil || !gatewayid.EqualGID(typed, presented) {
			return clierr.New("cancelled", clierr.ExitDenied, "the fingerprint does not match; the pinned identity is unchanged", "")
		}
	default:
		return clierr.New("gateway_identity_changed", clierr.ExitDenied, "confirm the new identity with --expect <kelso-gw:fingerprint>", "")
	}
	cfg.GatewayIdentity, cfg.LegacySPKI = now, ""
	if err := st.Save(cfg); err != nil {
		return err
	}
	if len(cfg.Pins) > 0 {
		inv.note("%d broker pin(s) kept; each broker's join identity is checked against the new pin at its next use", len(cfg.Pins))
	}
	return inv.print(map[string]any{"gateway": cfg.Gateway, "gateway_identity": now, "changed": true, "chain": chained, "broker_pins": len(cfg.Pins)}, nil)
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Scheme == ub.Scheme && ua.Host == ub.Host
}

func runLogout(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	var ce *clierr.Error
	if errors.As(err, &ce) && ce.Code == string(problem.ReauthRequired) {
		// A child that config.toml gives other limits than were confirmed is refused, but its login can still be ended.
		if st, serr := inv.configStore(); serr == nil {
			if cs, cerr := inv.openStoreWith(st, nil, nil); cerr == nil {
				s, err = cs, nil
			}
		}
	}
	if err != nil {
		if errors.As(err, &ce) && ce.Code == "unauthenticated" {
			// Without a key or gateway the tokens can't be revoked; still don't leave them on disk.
			if st, err := inv.configStore(); err == nil {
				_ = st.Tokens().Update(ctx, func(*kelso.Tokens) (*kelso.Tokens, error) { return nil, nil })
			}
			return inv.print(map[string]any{"signed_out": true, "revoked": false}, nil)
		}
		return err
	}
	revokeErr := s.client.Revoke(ctx)
	if revokeErr != nil {
		// Still forget the tokens locally; say that the gateway didn't confirm.
		_ = s.tokens.Update(ctx, func(*kelso.Tokens) (*kelso.Tokens, error) { return nil, nil })
		inv.note("warning: the gateway did not confirm the revocation; the local tokens are deleted")
	}
	if inv.flag("forget_key") {
		if err := s.ks.Delete(); err != nil {
			return err
		}
	}
	if cfg, paths, err := inv.userConfig(ctx); err == nil {
		if r, err := inv.resolveLocal(); err == nil {
			if kids := ownChildrenOf(cfg, paths.UserDir, r.Profile.Name); len(kids) > 0 {
				inv.note("Child profiles %s have logins of their own and go on; `kelso logout --profile …` ends one.", strings.Join(kids, ", "))
			}
		}
	}
	return inv.print(map[string]any{"signed_out": true, "revoked": revokeErr == nil}, nil)
}

func runConfigShow(ctx context.Context, inv *invocation) error {
	st, err := inv.configStore()
	if err != nil {
		return err
	}
	cfg, err := st.Load()
	if err != nil {
		return configError(err)
	}
	ks := inv.keystore(st)
	r, _ := inv.resolveLocal()
	out := map[string]any{
		"profile":          r.Profile.Name,
		"rule":             string(r.Rule),
		"dir":              st.Dir,
		"gateway":          cfg.Gateway,
		"gateway_identity": cfg.GatewayIdentity,
		"tls_binding_only": cfg.TLSBindingOnly,
		"key_store":        ks.Name(),
		"broker_pins":      len(cfg.Pins),
		"audit_origin":     cfg.AuditOrigin,
		"audit_keys":       len(cfg.AuditKeys),
		"tokens":           "none",
	}
	if k, err := ks.Load(); err == nil {
		out["dpop_jkt"] = k.Thumbprint()
	}
	if t, err := st.Tokens().Load(ctx); err == nil && t.Refresh != "" {
		out["tokens"] = "set"
	}
	return inv.print(out, nil)
}

// canonicalGateway is the https origin as the gateway signs it in its TLS binding (lower-case host, no default
// port), so a URL typed with upper-case letters is the same gateway. Loopback http URLs are kept as typed.
func canonicalGateway(gw string) string {
	if !isHTTPS(gw) {
		return gw
	}
	if o, err := gatewayid.CanonicalOrigin(gw); err == nil {
		return o
	}
	return gw
}

// validGatewayURL accepts https URLs, and http only on loopback (development gateways).
func validGatewayURL(gw string) error {
	u, err := url.Parse(gw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return clierr.Usage("--gateway must be an https URL")
	}
	if u.Path != "" && u.Path != "/" {
		return clierr.Usage("--gateway must be the gateway's origin, without a path (https://host[:port])")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if h == "localhost" || h == "127.0.0.1" || h == "::1" {
			return nil
		}
	}
	return clierr.Usage("--gateway must be an https URL (plain http only on loopback)")
}
