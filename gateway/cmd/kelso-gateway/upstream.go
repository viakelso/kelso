package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/pkg/termout"
)

// The workspace's upstream OpenID provider from the host (ADR-0026, ADR-0027 §4):
//
//	kelso-gateway admin upstream set   add the provider, or change it (issuer and client included: the host-only path)
//	kelso-gateway admin upstream show  print it
//	kelso-gateway admin upstream test  fetch its discovery document and keys as the gateway would; with --issuer,
//	                                   preview a provider before it is added (its hosts and the URLs to register)
//	kelso-gateway admin upstream offboard  end a person's link as a deprovisioning event would (ADR-0027 §8): their
//	                                   sessions and token families end and the link needs a fresh sign-in
//
// Host access is the root of trust, as for enrol codes: set needs no step-up, and its change is audited
// (settings.idp_changed, via host). The client secret comes from KELSO_UPSTREAM_CLIENT_SECRET or its _FILE, never
// from an argument; so does the events secret, from KELSO_UPSTREAM_EVENTS_SECRET or its _FILE. KELSO_UPSTREAM_CA_FILE adds PEM roots for a provider behind a private CA (serve reads it too).

const upstreamUsage = `usage: kelso-gateway admin upstream set|show|test|offboard [flags]

  set   add the workspace's provider or change it: --issuer URL --client-id ID
        --client-auth client_secret_basic|private_key_jwt (secret from KELSO_UPSTREAM_CLIENT_SECRET[_FILE]; for
        private_key_jwt kelso makes a key of a type the provider takes, or imports the PEM private key in
        KELSO_UPSTREAM_CLIENT_KEY_FILE, named by --client-key-id)
        [--display-name] [--allow-private-network] [--signin-prompt-login]
        [--offline-access] [--recheck-interval-seconds N] (ask the provider about linked users this often)
        [--extra-scopes a,b] (scopes beside openid, such as one that picks the provider's organisation)
        [--accept-hosts h1,h2] (a changed discovery document's hosts)
        [--acr-any a,b] [--amr-any a,b] [--skew-seconds N] (what a confirmation must carry; at the host at once,
        through the API a weakening waits for a second owner or admin)
        [--events-jwt] [--events-subject /pointer] [--events-type /pointer] [--events-secret-clear] (deprovisioning
        events, posted to the events URL show prints: signed with the secret in KELSO_UPSTREAM_EVENTS_SECRET[_FILE],
        or with --events-jwt Security Event Tokens signed by the provider's keys; the subject at the JSON pointer,
        default /sub, Zitadel's at /aggregateID; a JSON event's type, for the audit, default /type, Zitadel's at
        /event_type)
        [--yes] (a new issuer removes the links and revokes their users' token families)
  show  print the provider (--json)
  test  fetch the discovery document and keys (--json)
        --issuer URL [--allow-private-network]: preview a provider before set adds it (nothing is stored): the hosts
        its discovery document names (set --accept-hosts takes the confirmed list) and the URLs to register
  offboard  end a person's link at once, as the provider's deprovisioning event would: --sub SUBJECT (the person's
        subject at the provider) or --user usr_… (every link of the user); their sessions and token families end
        and the link needs a fresh sign-in (upstream.deprovisioned, via host)`

// upstreamRoots are the roots trusted for the provider's TLS: the system roots, plus KELSO_UPSTREAM_CA_FILE's PEM
// certificates when set.
func upstreamRoots() (*x509.CertPool, error) {
	path := os.Getenv("KELSO_UPSTREAM_CA_FILE")
	if path == "" {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the file
	if err != nil {
		return nil, fmt.Errorf("KELSO_UPSTREAM_CA_FILE: %w", err)
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("KELSO_UPSTREAM_CA_FILE: %s holds no PEM certificate", path)
	}
	return pool, nil
}

// hostUpstream is the relying party of the host's workspace, for the host commands.
func hostUpstream(h *host) (*upstream.Service, error) {
	roots, err := upstreamRoots()
	if err != nil {
		return nil, err
	}
	return upstream.New(upstream.Config{Workspace: h.cfg.Workspace, Store: h.db, Keys: h.km, Audit: h.alog,
		PublicOrigin: strings.TrimSuffix(h.cfg.Origin, "/"), Confirmer: hostConfirmer{}, RootCAs: roots})
}

// hostConfirmer is the host commands' Confirmer. They change the provider as the host (ChangeOptions.Host), which
// never asks the confirmation method; anything that would ask is refused rather than guessed.
type hostConfirmer struct{ core.Confirmer }

func (hostConfirmer) Method(context.Context, core.WorkspaceID) (core.ConfirmMethod, error) {
	return "", errors.New("the host commands don't read the confirmation method")
}

// upstreamFlags are set's flags; init --upstream takes the same with an upstream- prefix.
type upstreamFlags struct {
	issuerFlag                                                          string // the issuer flag's name
	issuer, clientID, clientAuth, displayName, acceptHosts              *string
	acrAny, amrAny, extraScopes, clientKeyID, eventsSubject, eventsType *string
	skew, recheck                                                       *int
	allowPrivate, offline, promptLogin, eventsJWT, clearEvents          *bool
	set                                                                 map[string]bool // the flags given
}

// addUpstreamFlags adds set's flags with prefix; with a prefix ("upstream-") the issuer flag is the prefix's word
// alone (init --upstream ISSUER --upstream-client-id …).
func addUpstreamFlags(fs *flag.FlagSet, prefix string) *upstreamFlags {
	issuerFlag := "issuer"
	if prefix != "" {
		issuerFlag = strings.TrimSuffix(prefix, "-")
	}
	return &upstreamFlags{issuerFlag: issuerFlag,
		issuer:        fs.String(issuerFlag, "", "the upstream OpenID provider's issuer (https; its discovery document must name it exactly)"),
		clientID:      fs.String(prefix+"client-id", "", "kelso's client id at the provider"),
		clientAuth:    fs.String(prefix+"client-auth", "", "client_secret_basic (secret from KELSO_UPSTREAM_CLIENT_SECRET[_FILE]) or private_key_jwt"),
		displayName:   fs.String(prefix+"display-name", "", "the name the sign-in page shows (default: the issuer's host)"),
		acceptHosts:   fs.String(prefix+"accept-hosts", "", "comma-separated: accept a changed discovery document's hosts"),
		acrAny:        fs.String(prefix+"acr-any", "", "comma-separated acr values a confirmation must carry one of (given empty: any; sign-in strength is the provider's policy)"),
		amrAny:        fs.String(prefix+"amr-any", "", "comma-separated amr values a confirmation must carry one of (given empty: any; sign-in strength is the provider's policy)"),
		extraScopes:   fs.String(prefix+"extra-scopes", "", "comma-separated scopes to ask for beside openid (given empty: none)"),
		clientKeyID:   fs.String(prefix+"client-key-id", "", "the kid of the private_key_jwt key imported from KELSO_UPSTREAM_CLIENT_KEY_FILE"),
		recheck:       fs.Int(prefix+"recheck-interval-seconds", 0, "with offline access, how often kelso asks the provider about a linked user"),
		skew:          fs.Int(prefix+"skew-seconds", 0, "clock skew allowed against the provider, 0 to 120"),
		allowPrivate:  fs.Bool(prefix+"allow-private-network", false, "allow a provider on a private or loopback address"),
		offline:       fs.Bool(prefix+"offline-access", false, "ask for a refresh token, so the recheck can ask the provider"),
		promptLogin:   fs.Bool(prefix+"signin-prompt-login", false, "make every sign-in authenticate afresh at the provider"),
		eventsJWT:     fs.Bool(prefix+"events-jwt", false, "also take deprovisioning events signed by the provider's keys (a JWS body)"),
		eventsSubject: fs.String(prefix+"events-subject", "", "the JSON pointer to the subject in a deprovisioning event (default /sub; Zitadel: /aggregateID)"),
		eventsType:    fs.String(prefix+"events-type", "", "the JSON pointer to a JSON deprovisioning event's type, for the audit (default /type; Zitadel: /event_type)"),
		clearEvents:   fs.Bool(prefix+"events-secret-clear", false, "remove the deprovisioning events secret"),
	}
}

// input is the provider input of the flags given, on top of cur (nil for a new provider).
func (f *upstreamFlags) input(cur *upstream.Provider, prefix string) (upstream.ProviderInput, error) {
	in := upstream.ProviderInput{Issuer: *f.issuer, ClientID: *f.clientID, ClientAuth: *f.clientAuth}
	if cur != nil {
		if in.Issuer == "" {
			in.Issuer = cur.Issuer
		}
		if in.ClientID == "" {
			in.ClientID = cur.ClientID
		}
		if in.ClientAuth == "" {
			in.ClientAuth = cur.ClientAuth
		}
	}
	if in.Issuer == "" || in.ClientID == "" || in.ClientAuth == "" {
		return in, fmt.Errorf("--%s, --%sclient-id and --%sclient-auth are required", f.issuerFlag, prefix, prefix)
	}
	secret, err := secretEnv("KELSO_UPSTREAM_CLIENT_SECRET")
	if err != nil {
		return in, err
	}
	if secret != "" {
		in.ClientSecret = &secret
	}
	if path := os.Getenv("KELSO_UPSTREAM_CLIENT_KEY_FILE"); path != "" {
		b, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the key file
		if err != nil {
			return in, fmt.Errorf("KELSO_UPSTREAM_CLIENT_KEY_FILE: %w", err)
		}
		key := string(b)
		clear(b)
		in.ClientKey = &key
	}
	events, err := secretEnv("KELSO_UPSTREAM_EVENTS_SECRET")
	if err != nil {
		return in, err
	}
	switch {
	case events != "" && *f.clearEvents:
		return in, fmt.Errorf("--%sevents-secret-clear and KELSO_UPSTREAM_EVENTS_SECRET: one or the other", prefix)
	case events != "":
		in.EventsSecret = &events
	case *f.clearEvents:
		in.EventsSecret = new(string)
	}
	if f.set[prefix+"events-jwt"] {
		in.EventsJWT = f.eventsJWT
	}
	if f.set[prefix+"events-type"] {
		in.EventsType = f.eventsType
	}
	if f.set[prefix+"events-subject"] {
		in.EventsSubject = f.eventsSubject
	}
	if f.set[prefix+"client-key-id"] {
		in.ClientKeyID = f.clientKeyID
	}
	if f.set[prefix+"extra-scopes"] {
		l := splitList(*f.extraScopes)
		in.ExtraScopes = &l
	}
	if f.set[prefix+"recheck-interval-seconds"] {
		in.RecheckSeconds = f.recheck
	}
	if f.set[prefix+"display-name"] {
		in.DisplayName = f.displayName
	}
	if f.set[prefix+"allow-private-network"] {
		in.AllowPrivateNetwork = f.allowPrivate
	}
	if f.set[prefix+"offline-access"] {
		in.OfflineAccess = f.offline
	}
	if f.set[prefix+"signin-prompt-login"] {
		in.SigninPromptLogin = f.promptLogin
	}
	if f.set[prefix+"acr-any"] {
		l := splitList(*f.acrAny)
		in.ACRAny = &l
	}
	if f.set[prefix+"amr-any"] {
		l := splitList(*f.amrAny)
		in.AMRAny = &l
	}
	if f.set[prefix+"skew-seconds"] {
		in.SkewSeconds = f.skew
	}
	if *f.acceptHosts != "" {
		for _, h := range strings.Split(*f.acceptHosts, ",") {
			in.AcceptHosts = append(in.AcceptHosts, strings.TrimSpace(h))
		}
	}
	return in, nil
}

// splitList is a comma-separated list without empty items; "" is the empty list.
func splitList(v string) []string {
	out := []string{}
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func flagsGiven(fs *flag.FlagSet) map[string]bool {
	m := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { m[f.Name] = true })
	return m
}

// setUpstream adds the workspace's provider, or changes the one it has, as the host (no step-up, no host_only). A new
// issuer that would remove links (and revoke their users' token families) is refused unless confirmed (--yes), with
// what it would do.
func setUpstream(ctx context.Context, up *upstream.Service, f *upstreamFlags, prefix string, by core.UserID, confirmed bool) (upstream.Provider, bool, error) {
	ps, err := up.Providers(ctx)
	if err != nil {
		return upstream.Provider{}, false, err
	}
	o := upstream.ChangeOptions{By: by, Host: true}
	if len(ps) == 0 {
		in, err := f.input(nil, prefix)
		if err != nil {
			return upstream.Provider{}, false, err
		}
		p, err := up.Create(ctx, in, o)
		return p, true, err
	}
	in, err := f.input(&ps[0], prefix)
	if err != nil {
		return upstream.Provider{}, false, err
	}
	if in.Issuer != ps[0].Issuer && !confirmed {
		warn, err := up.RemovalWarning(ctx, ps[0].ID, "The new issuer")
		if err != nil {
			return upstream.Provider{}, false, err
		}
		if warn != "" {
			return upstream.Provider{}, false, errors.New(warn + " Run again with --yes to go ahead.")
		}
	}
	p, err := up.Update(ctx, ps[0].ID, in, o)
	return p, false, err
}

func cmdUpstream(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || (args[0] != "set" && args[0] != "show" && args[0] != "test" && args[0] != "offboard") {
		_, _ = fmt.Fprintln(stderr, upstreamUsage)
		return errors.New("admin upstream: set, show, test or offboard")
	}
	verb := args[0]
	fs := flag.NewFlagSet("admin upstream "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	asJSON := fs.Bool("json", false, "print JSON")
	var f *upstreamFlags
	var yes *bool
	var previewIssuer *string
	var previewPrivate *bool
	var sub, user *string
	switch verb {
	case "set":
		f = addUpstreamFlags(fs, "")
		yes = fs.Bool("yes", false, "go ahead with a new issuer that removes links and revokes their users' token families")
	case "test":
		previewIssuer = fs.String("issuer", "", "preview this issuer before it is added (nothing is stored)")
		previewPrivate = fs.Bool("allow-private-network", false, "allow a provider on a private or loopback address")
	case "offboard":
		sub = fs.String("sub", "", "the person's subject at the provider")
		user = fs.String("user", "", "the kelso user (usr_…) whose every link ends")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("admin upstream %s: unexpected argument %q", verb, fs.Arg(0))
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	up, err := hostUpstream(h)
	if err != nil {
		return err
	}
	switch verb {
	case "set":
		f.set = flagsGiven(fs)
		// The provider row names who added it: on the host, the owner init bootstrapped (the entry says via host).
		p, created, err := setUpstream(ctx, up, f, "", h.cfg.Owner, *yes)
		if err != nil {
			return err
		}
		return printProvider(stdout, up, p, created, *asJSON)
	case "show":
		ps, err := up.Providers(ctx)
		if err != nil {
			return err
		}
		if len(ps) == 0 {
			return errors.New("the workspace has no upstream provider (kelso-gateway admin upstream set adds one)")
		}
		return printProvider(stdout, up, ps[0], false, *asJSON)
	case "offboard":
		return offboard(ctx, stdout, up, *sub, core.UserID(*user), *asJSON)
	default:
		if *previewIssuer != "" {
			return previewUpstream(ctx, stdout, up, *previewIssuer, *previewPrivate, *asJSON)
		}
		if *previewPrivate {
			return errors.New("admin upstream test: --allow-private-network goes with --issuer")
		}
		ps, err := up.Providers(ctx)
		if err != nil {
			return err
		}
		if len(ps) == 0 {
			return errors.New("the workspace has no upstream provider (kelso-gateway admin upstream set adds one)")
		}
		doc, kids, err := up.Test(ctx, ps[0].ID)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(stdout, map[string]any{"issuer": doc.Issuer, "hosts": doc.Hosts, "key_thumbprints": kids,
				"end_session": doc.EndSessionEndpoint != "", "iss_parameter": doc.IssParameter})
		}
		p := termout.New(stdout)
		p.Section("Upstream provider reachable")
		p.Fields("issuer", doc.Issuer, "hosts", strings.Join(doc.Hosts, ", "), "keys", strings.Join(kids, ", "))
		if doc.EndSessionEndpoint == "" {
			p.Note("The provider advertises no end_session_endpoint: signing out of kelso doesn't sign out there.")
		}
		return p.Err()
	}
}

// offboard ends a person's link from the host: by subject at the workspace's provider, or every link of a user.
func offboard(ctx context.Context, w io.Writer, up *upstream.Service, sub string, user core.UserID, asJSON bool) error {
	if (sub == "") == (user == "") {
		return errors.New("admin upstream offboard: --sub or --user, one of them")
	}
	var ended []string
	if user != "" {
		links, err := up.OffboardUser(ctx, user)
		if err != nil {
			return err
		}
		for _, l := range links {
			ended = append(ended, l.Subject)
		}
	} else {
		ps, err := up.Providers(ctx)
		if err != nil {
			return err
		}
		if len(ps) == 0 {
			return errors.New("the workspace has no upstream provider")
		}
		if user, err = up.Offboard(ctx, ps[0].ID, sub); err != nil {
			return err
		}
		ended = []string{sub}
	}
	if asJSON {
		return printJSON(w, map[string]any{"user": string(user), "subjects": ended})
	}
	p := termout.New(w)
	p.Section("Offboarded")
	p.Fields("user", string(user), "subjects", strings.Join(ended, ", "))
	p.Note("Their sessions and token families ended; the link needs a fresh sign-in at the provider.")
	return p.Err()
}

// previewUpstream fetches an issuer's discovery document before the provider is added, and prints the hosts it names
// with the URLs to register at the provider. The operator confirms the hosts; set --accept-hosts binds them.
func previewUpstream(ctx context.Context, w io.Writer, up *upstream.Service, issuer string, allowPrivate, asJSON bool) error {
	doc, err := up.Preview(ctx, issuer, allowPrivate)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(w, map[string]any{"issuer": doc.Issuer, "hosts": doc.Hosts,
			"redirect_uri": up.RedirectURI(), "post_logout_redirect_uri": up.PostLogoutURI(),
			"end_session": doc.EndSessionEndpoint != "", "iss_parameter": doc.IssParameter})
	}
	p := termout.New(w)
	p.Section("Upstream provider preview (nothing stored)")
	p.Fields("issuer", doc.Issuer, "hosts", strings.Join(doc.Hosts, ", "),
		"redirect URI", up.RedirectURI(), "post-logout URI", up.PostLogoutURI())
	if doc.EndSessionEndpoint == "" {
		p.Note("The provider advertises no end_session_endpoint: signing out of kelso doesn't sign out there.")
	}
	return p.Err()
}

// printProvider prints a provider for people, or as JSON.
// TopDirectNote is what a new provider does to the permission policies' top_direct relaxations (ADR-0027 §4).
const TopDirectNote = "with a provider, top_direct relaxations in the permission policies are inert unless " +
	"confirmations use passkeys only (per_person, the default, and upstream let people confirm at the provider): " +
	"a top-level token's floor ops ask for a confirmation again; kelso-gateway admin confirmations set passkey " +
	"keeps them"

func printProvider(w io.Writer, up *upstream.Service, pv upstream.Provider, created, asJSON bool) error {
	warnings := pv.Warnings()
	if created {
		warnings = append(warnings, TopDirectNote)
	}
	if asJSON {
		out := map[string]any{"id": string(pv.ID), "issuer": pv.Issuer, "client_id": pv.ClientID,
			"client_auth": pv.ClientAuth, "allowed_hosts": pv.Hosts, "client_secret_set": pv.SecretSet,
			"created": created, "redirect_uri": up.RedirectURI(), "post_logout_redirect_uri": up.PostLogoutURI(),
			"acr_any": nonNil(pv.Settings.ACRAny), "amr_any": nonNil(pv.Settings.AMRAny), "skew_seconds": pv.Settings.SkewS,
			"extra_scopes": nonNil(pv.Settings.ExtraScopes), "offline_access": pv.Settings.OfflineAccess,
			"recheck_interval_seconds": pv.Settings.RecheckIntervalS, "events_secret_set": pv.EventsSecretSet,
			"events_jwt": pv.Settings.EventsJWT, "events_subject": pv.Settings.EventsSubject(),
			"events_type": pv.Settings.EventsType(),
			"events_url":  up.EventsURL(pv.ID)}
		if len(pv.Settings.ClientJWK) > 0 {
			out["client_public_jwk"] = pv.Settings.ClientJWK
		}
		if len(warnings) > 0 {
			out["warnings"] = warnings
		}
		return printJSON(w, out)
	}
	p := termout.New(w)
	title := "Upstream provider"
	if created {
		title += " (new)"
	}
	p.Section(title)
	p.Fields("id", string(pv.ID), "name", pv.DisplayName, "issuer", pv.Issuer, "client", pv.ClientID+" ("+pv.ClientAuth+")",
		"hosts", strings.Join(pv.Hosts, ", "), "acr_any", anyOf(pv.Settings.ACRAny), "amr_any", anyOf(pv.Settings.AMRAny),
		"extra scopes", strings.Join(pv.Settings.ExtraScopes, " "), "skew", pv.Settings.Skew().String(),
		"offline access", fmt.Sprint(pv.Settings.OfflineAccess), "recheck", pv.Settings.RecheckInterval().String(),
		"reauth", pv.Settings.ReauthInterval().String())
	for _, warn := range warnings {
		p.Note("%s", warn)
	}
	if len(pv.Settings.ClientJWK) > 0 {
		var jwk bytes.Buffer
		if err := json.Compact(&jwk, pv.Settings.ClientJWK); err != nil {
			return err
		}
		p.Copy("Register this public key for the client at the provider (private_key_jwt):", jwk.String())
	}
	p.Copy("Redirect URI to register at the provider:", up.RedirectURI())
	p.Copy("Post-logout redirect URI:", up.PostLogoutURI())
	if pv.EventsSecretSet || pv.Settings.EventsJWT {
		p.Fields("events subject", pv.Settings.EventsSubject(), "events type", pv.Settings.EventsType(), "events signed", eventsSigned(pv))
		p.Copy("Deprovisioning events URL (the provider posts user deactivated, removed and locked here):", up.EventsURL(pv.ID))
	}
	return p.Err()
}

// eventsSigned names how the provider's events are signed.
func eventsSigned(pv upstream.Provider) string {
	switch {
	case pv.EventsSecretSet && pv.Settings.EventsJWT:
		return "the events secret, or the provider's keys (Security Event Tokens)"
	case pv.EventsSecretSet:
		return "the events secret"
	default:
		return "the provider's keys (Security Event Tokens)"
	}
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// anyOf shows an accepted-values list: empty accepts any value.
func anyOf(l []string) string {
	if len(l) == 0 {
		return "any"
	}
	return strings.Join(l, ", ")
}
