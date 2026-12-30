package app

import (
	"context"
	"net/http"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// The caller's links to the workspace's identity provider, leaving a workspace (29 Leaving), and the workspace's
// identity provider (ADR-0026). Adding a provider, and a change that changes who the provider is or weakens what it
// must prove, is held for a second owner or admin (kelso.settings.idp@1; ADR-0027 §4): the command exits 5 with the
// approval. With one owner or admin the gateway refuses it (host_only), and the host command
// `kelso-gateway admin upstream set` makes it.

var linkColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "IDP", Path: "idp"}, {Header: "ISSUER", Path: "issuer"},
	{Header: "SUBJECT", Path: "subject"}, {Header: "EMAIL", Path: "email"}, {Header: "LINKED", Path: "created_at"},
	{Header: "LAST SIGN-IN", Path: "last_auth_at"},
}

var idpColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "NAME", Path: "display_name"}, {Header: "ISSUER", Path: "issuer"},
	{Header: "CLIENT", Path: "client_id"}, {Header: "AUTH", Path: "client_auth"}, {Header: "SECRET SET", Path: "client_secret_set"},
	{Header: "HOSTS", Path: "allowed_hosts"}, {Header: "WARNINGS", Path: "warnings"},
}

// idpFlags are the provider settings `idp add` and `idp set` take; the secret is read from standard input only.
func idpFlags(add bool) []argv.Flag {
	return []argv.Flag{
		{Name: "issuer", Kind: argv.String, Required: add, Help: "the provider's issuer (https; its discovery document must name it exactly)"},
		{Name: "client-id", Kind: argv.String, Required: add, Help: "kelso's client id at the provider"},
		{Name: "client-auth", Kind: argv.String, Required: add, Values: []string{"client_secret_basic", "private_key_jwt"},
			Help: "how kelso authenticates to the provider"},
		{Name: "client-secret-stdin", Kind: argv.Bool, Help: "read the client secret from standard input (client_secret_basic)"},
		{Name: "client-key-stdin", Kind: argv.Bool, Help: "read a PEM private key the provider made from standard input (private_key_jwt; otherwise kelso makes one)"},
		{Name: "client-key-id", Kind: argv.String, Help: "the kid the provider named the imported key by"},
		{Name: "extra-scopes", Kind: argv.List, Help: "scopes to ask for beside openid, such as one that picks the provider's organisation (\"\": none)"},
		{Name: "display-name", Kind: argv.String, Help: "the name shown on the sign-in page"},
		{Name: "acr-values", Kind: argv.List, Help: "the acr values to request"},
		{Name: "acr-any", Kind: argv.List, Help: "a confirmation's acr must be one of these (\"\": any)"},
		{Name: "amr-any", Kind: argv.List, Help: "a confirmation's amr must contain one of these (\"\": any)"},
		{Name: "skew-seconds", Kind: argv.Int, Help: "clock skew allowed (0 to 120)"},
		{Name: "allow-private-network", Kind: argv.String, Values: []string{"true", "false"}, Help: "allow a provider on a private network"},
		{Name: "signin-prompt-login", Kind: argv.String, Values: []string{"true", "false"}, Help: "ask the provider for a fresh sign-in each time"},
		{Name: "recheck-interval-seconds", Kind: argv.Int, Help: "how often kelso asks the provider about a linked user"},
		{Name: "offline-access", Kind: argv.String, Values: []string{"true", "false"}, Help: "ask for a refresh token for rechecks"},
		{Name: "reauth-interval-seconds", Kind: argv.Int, Help: "without a refresh token, how often a fresh provider sign-in is needed"},
		{Name: "accept-hosts", Kind: argv.List, Help: "accept the changed host list of the provider's discovery document"},
		noBrowser,
	}
}

func init() {
	register(&command{
		name:     "identities list",
		summary:  "List your links to the workspace's identity provider",
		examples: []string{"kelso identities list", "kelso identities list --json"},
		run:      runIdentitiesList,
	})
	register(&command{
		name:     "identities unlink",
		summary:  "Remove a link to the identity provider (step-up; refused when it is your last way in)",
		examples: []string{"kelso identities unlink oil_…", "kelso identities unlink oil_… --no-browser"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "identity", Required: true}}, Flags: []argv.Flag{noBrowser}},
		run:      runIdentitiesUnlink,
	})
	register(&command{
		name: "workspace leave",
		summary: "Leave a workspace (step-up): your tokens, sessions and devices there are revoked and your personal " +
			"connections disabled; your account stays. The last owner can't leave",
		examples: []string{"kelso workspace leave", "kelso workspace leave wsp_…"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "workspace"}}, Flags: []argv.Flag{noBrowser}},
		run:      runWorkspaceLeave,
	})
	register(&command{
		name:     "idp list",
		summary:  "List the workspace's identity providers",
		examples: []string{"kelso idp list", "kelso idp list --json"},
		run:      runIdpList,
	})
	register(&command{
		name:     "idp show",
		summary:  "Show an identity provider: its pinned hosts, client and warnings",
		examples: []string{"kelso idp show idp_…", "kelso idp show idp_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "idp", Required: true}}},
		run:      runIdpShow,
	})
	register(&command{
		name: "idp add",
		summary: "Add the workspace's identity provider (step-up; held for a second owner or admin, exit 5; with " +
			"one owner or admin, `kelso-gateway admin upstream set` on the host)",
		examples: []string{
			"kelso idp add --issuer https://id.example.com --client-id kelso --client-auth private_key_jwt",
			"kelso idp add --issuer https://id.example.com --client-id kelso --client-auth client_secret_basic --client-secret-stdin < secret",
		},
		spec: argv.Spec{Flags: idpFlags(true)},
		run:  runIdpAdd,
	})
	register(&command{
		name: "idp set",
		summary: "Change an identity provider: the flags given, the rest kept (a step-up when it widens; a new issuer " +
			"or client, or accepting weaker sign-ins, is held for a second owner or admin, exit 5)",
		examples: []string{
			"kelso idp set idp_… --amr-any hwk,swk",
			"kelso idp set idp_… --client-secret-stdin < secret",
			"kelso idp set idp_… --client-key-stdin --client-key-id 123456789 < provider-key.pem",
			"kelso idp set idp_… --extra-scopes urn:zitadel:iam:org:id:123456789",
			"kelso idp set idp_… --accept-hosts id.example.com,keys.example.com",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "idp", Required: true}}, Flags: idpFlags(false)},
		run:  runIdpSet,
	})
	register(&command{
		name:     "idp remove",
		summary:  "Remove an identity provider (step-up; refused while it is someone's last way in or the confirmation method)",
		examples: []string{"kelso idp remove idp_…", "kelso idp remove idp_… --no-browser"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "idp", Required: true}}, Flags: []argv.Flag{noBrowser}},
		run:      runIdpRemove,
	})
}

func runIdentitiesList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().ListIdentitiesWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200.Items, linkColumns)
}

func runIdentitiesUnlink(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id := inv.str("identity")
	hdr, err := inv.stepUp(ctx, s, http.MethodDelete, "/v1/me/identities/{identity}", map[string]string{"identity": id}, nil, "Unlink identity "+id)
	if err != nil {
		return err
	}
	r, err := s.admin().UnlinkIdentityWithResponse(ctx, id, &api.UnlinkIdentityParams{KelsoStepUp: &hdr})
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	inv.note("Unlinked %s.", id)
	return inv.print(map[string]any{"unlinked": id}, nil)
}

func runWorkspaceLeave(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	wsp := inv.str("workspace")
	if wsp == "" {
		me, err := s.admin().GetMeWithResponse(ctx)
		if err := check(me, err, http.StatusOK); err != nil {
			return err
		}
		wsp = me.JSON200.Workspace
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/me/memberships/{workspace}/leave", map[string]string{"workspace": wsp}, nil,
		"Leave workspace "+wsp+": your tokens, sessions and devices there are revoked and your personal connections disabled")
	if err != nil {
		return err
	}
	r, err := s.admin().LeaveWorkspaceWithResponse(ctx, wsp, &api.LeaveWorkspaceParams{KelsoStepUp: &hdr})
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	inv.note("You left %s. Your sign-ins there no longer work: `kelso logout` removes this one. Revoke the credentials "+
		"you gave your personal connections' services there too.", wsp)
	inv.noteDrafts(r.JSON200.Drafts)
	return inv.print(ended("left", wsp, r.JSON200.Drafts), nil)
}

func runIdpList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().ListIdentityProvidersWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200.Items, idpColumns)
}

func runIdpShow(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetIdentityProviderWithResponse(ctx, inv.str("idp"))
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	inv.noteWarnings(r.JSON200.Warnings)
	return inv.print(r.JSON200, idpColumns)
}

func (inv *invocation) noteWarnings(w *[]string) {
	if w != nil {
		for _, s := range *w {
			inv.note("warning: %s", s)
		}
	}
}

// idpInput applies the flags given to in; changed lists them for the step-up's summary. The secret is read from
// standard input and kept out of the summary.
func (inv *invocation) idpInput(ctx context.Context, in *api.IdentityProviderInput) (changed []string, err error) {
	set := func(name string) bool { return inv.res.Set[name] }
	strs := func(name string) *[]string { v, _ := inv.res.Values[name].([]string); return &v }
	boolOf := func(name string) *bool { b := inv.str(name) == "true"; return &b }
	for _, f := range []struct {
		name  string
		apply func()
	}{
		{"issuer", func() { in.Issuer = inv.str("issuer") }},
		{"client_id", func() { in.ClientId = inv.str("client_id") }},
		{"client_auth", func() { in.ClientAuth = api.IdentityProviderInputClientAuth(inv.str("client_auth")) }},
		{"display_name", func() { in.DisplayName = ptrTo(inv.str("display_name")) }},
		{"acr_values", func() { in.AcrValues = strs("acr_values") }},
		{"extra_scopes", func() { in.ExtraScopes = strs("extra_scopes") }},
		{"client_key_id", func() { in.ClientKeyId = ptrTo(inv.str("client_key_id")) }},
		{"acr_any", func() { in.AcrAny = strs("acr_any") }},
		{"amr_any", func() { in.AmrAny = strs("amr_any") }},
		{"allow_private_network", func() { in.AllowPrivateNetwork = boolOf("allow_private_network") }},
		{"signin_prompt_login", func() { in.SigninPromptLogin = boolOf("signin_prompt_login") }},
		{"offline_access", func() { in.OfflineAccess = boolOf("offline_access") }},
		{"accept_hosts", func() { in.AcceptHosts = strs("accept_hosts") }},
	} {
		if set(f.name) {
			f.apply()
			changed = append(changed, strings.ReplaceAll(f.name, "_", " "))
		}
	}
	for _, f := range []struct {
		name string
		dst  **int
	}{{"skew_seconds", &in.SkewSeconds}, {"recheck_interval_seconds", &in.RecheckIntervalSeconds},
		{"reauth_interval_seconds", &in.ReauthIntervalSeconds}} {
		if n, ok := inv.intFlag(f.name); ok {
			*f.dst = ptrTo(n)
			changed = append(changed, strings.ReplaceAll(f.name, "_", " "))
		}
	}
	if inv.flag("client_secret_stdin") {
		raw, err := inv.readSecret(ctx, "client secret", "The provider's client secret (input hidden): ")
		if err != nil {
			return nil, err
		}
		secret := string(raw)
		clear(raw)
		inv.secrets = append(inv.secrets, secret)
		in.ClientSecret = &secret
		changed = append(changed, "client secret")
	}
	if inv.flag("client_key_stdin") {
		if inv.env.StdinTTY {
			// A PEM key spans lines; a terminal prompt reads one.
			return nil, clierr.Usage("pipe the key file: --client-key-stdin < key.pem")
		}
		raw, err := inv.readSecret(ctx, "client key", "")
		if err != nil {
			return nil, err
		}
		key := string(raw)
		clear(raw)
		inv.secrets = append(inv.secrets, key)
		in.ClientKey = &key
		changed = append(changed, "client key")
	}
	return changed, nil
}

func runIdpAdd(ctx context.Context, inv *invocation) error {
	var in api.IdentityProviderInput
	if _, err := inv.idpInput(ctx, &in); err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/identity-providers", nil, in,
		"Add the identity provider "+in.Issuer+" (client "+in.ClientId+", "+string(in.ClientAuth)+")")
	if err != nil {
		return err
	}
	key := newIdempotencyKey()
	r, err := s.admin().CreateIdentityProviderWithResponse(ctx, &api.CreateIdentityProviderParams{KelsoStepUp: &hdr, IdempotencyKey: &key}, in)
	if err := check(r, err, http.StatusCreated, http.StatusAccepted); err != nil {
		return err
	}
	if r.JSON202 != nil {
		if in.ClientSecret == nil && in.ClientAuth == api.IdentityProviderInputClientAuthClientSecretBasic {
			inv.note("Once it is approved, set the client secret: kelso idp set <idp> --client-secret-stdin")
		}
		return inv.heldChange(r.JSON202)
	}
	inv.noteWarnings(r.JSON201.Warnings)
	return inv.print(r.JSON201, idpColumns)
}

func runIdpSet(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id := inv.str("idp")
	cur, err := s.admin().GetIdentityProviderWithResponse(ctx, id)
	if err := check(cur, err, http.StatusOK); err != nil {
		return err
	}
	p := cur.JSON200
	etag := cur.HTTPResponse.Header.Get("ETag")
	if etag == "" {
		return clierr.New("internal", clierr.ExitOther, "the gateway sent the provider without an ETag", "")
	}
	// The PUT replaces the provider: start from it as it is, so what isn't named is kept.
	in := api.IdentityProviderInput{Issuer: p.Issuer, ClientId: p.ClientId, ClientAuth: api.IdentityProviderInputClientAuth(p.ClientAuth),
		DisplayName: p.DisplayName, AcrValues: p.AcrValues, AcrAny: p.AcrAny, AmrAny: p.AmrAny, SkewSeconds: p.SkewSeconds,
		AllowPrivateNetwork: p.AllowPrivateNetwork, SigninPromptLogin: p.SigninPromptLogin, RecheckIntervalSeconds: p.RecheckIntervalSeconds,
		OfflineAccess: p.OfflineAccess, ReauthIntervalSeconds: p.ReauthIntervalSeconds}
	changed, err := inv.idpInput(ctx, &in)
	if err != nil {
		return err
	}
	if len(changed) == 0 {
		return clierr.Usage("name a setting to change (`kelso idp set --help` lists them)")
	}
	// The gateway asks for a step-up when the change widens; a narrowing one goes without.
	var out *api.IdentityProvider
	var held *api.Approval
	err = inv.stepUpIfAsked(ctx, s, http.MethodPut, "/v1/admin/identity-providers/{idp}", map[string]string{"idp": id}, in, etag,
		"Change identity provider "+id+": "+strings.Join(changed, ", "), func(hdr *string) error {
			r, err := s.admin().UpdateIdentityProviderWithResponse(ctx, id, &api.UpdateIdentityProviderParams{KelsoStepUp: hdr, IfMatch: &etag}, in)
			if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
				return err
			}
			out, held = r.JSON200, r.JSON202
			return nil
		})
	if err != nil {
		return err
	}
	if held != nil {
		return inv.heldChange(held)
	}
	inv.noteWarnings(out.Warnings)
	return inv.print(out, idpColumns)
}

func runIdpRemove(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id := inv.str("idp")
	hdr, err := inv.stepUp(ctx, s, http.MethodDelete, "/v1/admin/identity-providers/{idp}", map[string]string{"idp": id}, nil, "Remove identity provider "+id)
	if err != nil {
		return err
	}
	r, err := s.admin().DeleteIdentityProviderWithResponse(ctx, id, &api.DeleteIdentityProviderParams{KelsoStepUp: &hdr})
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	inv.note("Removed identity provider %s.", id)
	return inv.print(map[string]any{"removed": id}, nil)
}
