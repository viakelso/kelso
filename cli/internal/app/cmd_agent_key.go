package app

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/dpop"
)

func init() {
	register(&command{
		name:    "agent key",
		summary: "Give this machine the new key of an agent that got one: with New key on its page in the web admin, or with `kelso team agent key` or `kelso team agent accept`",
		examples: []string{
			"kelso agent key agt_… --out ~/.config/kelso-agent-triage",
			"kelso agent key agt_… --out ~/.config/kelso-agent-triage --gateway https://… --gateway-identity kelso-gw:…",
			"kelso agent key agt_… --out ~/.config/kelso-agent-triage --gateway https://… --gateway-identity kelso-gw:… --tls-binding-only",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "agent", Required: true}}, Flags: []argv.Flag{
			{Name: "out", Kind: argv.String, Required: true, Help: "the agent's config directory: the one it had, whose old login is replaced, or a new one"},
			{Name: "gateway", Kind: argv.String, Help: "gateway base URL, when the directory is new"},
			{Name: "gateway-identity", Kind: argv.String, Help: "the gateway identity (kelso-gw:…) to pin, when the directory is new"},
			{Name: "tls-binding-only", Kind: argv.Bool, Help: "trust a self-signed or private-CA gateway through its pinned identity, as in kelso login"},
		}},
		run: runAgentKey,
	})
}

func runAgentKey(ctx context.Context, inv *invocation) error {
	agent := inv.str("agent")
	dir, err := filepath.Abs(inv.str("out"))
	if err != nil {
		return clierr.Usage("--out: " + err.Error())
	}
	own, ownDir, err := inv.ownConfig(ctx)
	if err != nil {
		return err
	}
	if abs, _ := filepath.Abs(ownDir); ownDir != "" && abs == dir {
		return clierr.Usage("--out is this CLI's own config directory; give the agent a directory of its own")
	}
	if err := inv.outsideUserConfig(dir); err != nil {
		return err
	}
	out := config.Store{Dir: dir}
	cfg, err := inv.agentGateway(own, out)
	if err != nil {
		return err
	}
	cfg.TLSBindingOnly = cfg.TLSBindingOnly || inv.flag("tls_binding_only")
	unlock, err := lockLogin(ctx, out)
	if err != nil {
		return err
	}
	defer unlock()
	if err := inv.nothingWorksIn(ctx, out); err != nil {
		return err
	}
	hc, identity, _, err := inv.loginTrust(ctx, cfg, cfg.Gateway)
	if err != nil {
		return err
	}
	cfg.GatewayIdentity = identity
	// Before the code is spent: a directory that can't be written would cost the person another one.
	if err := out.Save(cfg); err != nil {
		return configError(err)
	}
	key, err := dpop.Generate()
	if err != nil {
		return err
	}
	code, err := inv.readSecret(ctx, "code", "Code from the web admin: ")
	if err != nil {
		return err
	}
	logins, err := inv.bindAgentKey(ctx, hc, cfg.Gateway, agent, string(code), key)
	if err != nil {
		return err
	}
	l := logins[0]
	toks, err := loginTokens(l.RefreshTokens, deref(l.Session))
	if err != nil {
		return clierr.New("internal", clierr.ExitOther, "the gateway gave the agent no refresh token", "ask for another code in the web admin")
	}
	again := "the code is used: ask for another one in the web admin (Devices > New key)"
	ks := config.ChooseKeystore(out, inv.env.Getenv)
	if err := ks.Save(key); err != nil {
		return clierr.New("config", clierr.ExitOther, "cannot store the agent's key: "+output.Clean(err.Error()), again)
	}
	if err := out.Tokens().Update(ctx, func(*kelso.Tokens) (*kelso.Tokens, error) { return toks, nil }); err != nil {
		return clierr.New("config", clierr.ExitOther, "cannot store the agent's tokens: "+output.Clean(err.Error()), again)
	}
	inv.note("Agent %s (%s) has its new key, in %s.", output.Clean(l.Agent.Id), output.Clean(l.Agent.Name), ks.Name())
	inv.note("Restart what runs with KELSO_CONFIG_DIR=%s: it still holds the old one.", output.Clean(dir))
	inv.note("Its watches wait until its person lets them go on in the web admin (Watches).")
	if len(logins) > 1 {
		inv.note("It had %d logins. This directory holds the one used last; nothing uses the others now.", len(logins))
	}
	res := map[string]any{"agent": map[string]string{"id": l.Agent.Id, "name": l.Agent.Name}, "config_dir": dir, "scopes": l.Scopes,
		"connections": l.Connections, "gateway": cfg.Gateway, "gateway_identity": cfg.GatewayIdentity, "until_ended": l.UntilEnded}
	if l.ExpiresAt != nil {
		inv.note("Its login ends at %s, as before.", l.ExpiresAt.UTC().Format(time.RFC3339))
		res["expires_at"] = *l.ExpiresAt
	}
	return inv.print(res, nil)
}

// agentGateway is the configuration of the agent's directory out: what it has, else the flags, with what this CLI (own) knows of the
// same gateway. A code is only ever sent to a gateway whose identity somebody named.
func (inv *invocation) agentGateway(own *config.Config, out config.Store) (*config.Config, error) {
	cfg, err := out.Load()
	if err != nil {
		return nil, configError(err)
	}
	gw := inv.str("gateway")
	if gw != "" {
		if err := validGatewayURL(trimBase(gw)); err != nil {
			return nil, err
		}
		gw = canonicalGateway(trimBase(gw))
	}
	switch {
	case cfg.Gateway != "" && gw != "" && canonicalGateway(cfg.Gateway) != gw:
		return nil, clierr.New("gateway_mismatch", clierr.ExitDenied, "the directory belongs to another gateway ("+output.Clean(cfg.Gateway)+")",
			"choose another --out")
	case cfg.Gateway != "":
		gw = canonicalGateway(cfg.Gateway)
	case gw == "" && own.Gateway != "":
		gw = canonicalGateway(own.Gateway)
	case gw == "":
		return nil, clierr.Usage("the directory names no gateway yet; pass --gateway and --gateway-identity as the web admin shows them")
	}
	cfg.Gateway = gw
	if cfg.GatewayIdentity == "" && own.Gateway != "" && canonicalGateway(own.Gateway) == gw {
		cfg.GatewayIdentity, cfg.TLSBindingOnly = own.GatewayIdentity, own.TLSBindingOnly
		cfg.ClientID, cfg.Pins, cfg.AuditOrigin, cfg.AuditKeys = own.ClientID, own.Pins, own.AuditOrigin, own.AuditKeys
	}
	if isHTTPS(gw) && cfg.GatewayIdentity == "" && inv.str("gateway_identity") == "" {
		return nil, clierr.Usage("no gateway identity is pinned here; pass --gateway-identity kelso-gw:… as the web admin shows it")
	}
	return cfg, nil
}

// nothingWorksIn refuses a directory with a login that still works: it isn't the old one of an agent that was reset, and its key
// would be lost.
func (inv *invocation) nothingWorksIn(ctx context.Context, out config.Store) error {
	if _, err := out.Tokens().Load(ctx); errors.Is(err, kelso.ErrSignedOut) {
		return nil
	} else if err != nil {
		return configError(err)
	}
	s, err := inv.openStoreWith(out, nil, nil)
	if err == nil {
		var r *api.GetMeResponse
		r, err = s.api().GetMeWithResponse(ctx)
		err = check(r, err, http.StatusOK)
	}
	if err == nil {
		return clierr.New("conflict", clierr.ExitOther, output.Clean(out.Dir)+" holds a login that still works, so it isn't that of an agent that was reset",
			"choose another --out")
	}
	over := []problem.Code{problem.Unauthenticated, problem.ReauthRequired, problem.AuthorizationInactive, problem.AuthorizationExpired,
		problem.SessionEnded, "invalid_grant"}
	if ce := clierr.From(err); !slices.Contains(over, problem.Code(ce.Code)) {
		return err
	}
	return nil
}

// bindAgentKey enters the code for key, proving that this machine has it (RFC 9449), and answers one demand for a nonce.
func (inv *invocation) bindAgentKey(ctx context.Context, hc *http.Client, gw, agent, code string, key *dpop.Key) ([]api.AgentLogin, error) {
	u, err := url.Parse(gw + "/v1/agents/" + url.PathEscape(agent) + "/key")
	if err != nil {
		return nil, clierr.Usage("invalid gateway URL")
	}
	c, err := api.NewClientWithResponses(gw, api.WithHTTPClient(hc))
	if err != nil {
		return nil, err
	}
	nonce := ""
	for {
		proof, err := key.Proof(http.MethodPost, u, "", nonce, inv.env.Now())
		if err != nil {
			return nil, err
		}
		r, err := c.BindAgentKeyWithResponse(ctx, agent, &api.BindAgentKeyParams{DPoP: &proof}, api.BindAgentKeyJSONRequestBody{Code: code},
			func(_ context.Context, req *http.Request) error {
				req.Header.Set("Kelso-Client", "cli") // which only the SDK's own client sets by itself
				req.Header.Set("User-Agent", "kelso-cli/"+Version)
				return nil
			})
		if err == nil && nonce == "" && r.StatusCode() == http.StatusUnauthorized {
			if nonce = r.HTTPResponse.Header.Get("DPoP-Nonce"); nonce != "" {
				continue
			}
		}
		if err != nil || r.StatusCode() >= http.StatusInternalServerError {
			// No answer of the gateway's own: it may have taken the code, and the key that belongs to it is lost with this command.
			lost := *clierr.From(check(r, err, http.StatusOK))
			lost.Hint = "the gateway may have accepted the code already. If the same code is refused now, New key on the Devices page of " +
				"the web admin gives another one"
			return nil, &lost
		}
		if err := check(r, nil, http.StatusOK); err != nil {
			return nil, err
		}
		if len(r.JSON200.Logins) == 0 {
			return nil, clierr.New("internal", clierr.ExitOther, "the gateway gave the agent no login", "ask for another code in the web admin")
		}
		return r.JSON200.Logins, nil
	}
}

// loginTokens are the tokens to keep for a login with these refresh tokens, by resource. A login for the API carries the one for the
// MCP server beside it.
func loginTokens(refresh map[string]string, session string) (*kelso.Tokens, error) {
	toks := &kelso.Tokens{Session: session}
	switch {
	case refresh[kelso.ResourceAPI] != "":
		toks.Refresh = refresh[kelso.ResourceAPI]
		if rt := refresh[kelso.ResourceMCP]; rt != "" {
			toks.Exchanged = map[string]string{kelso.ResourceMCP: rt}
		}
	case refresh[kelso.ResourceMCP] != "":
		toks.Refresh = refresh[kelso.ResourceMCP]
	default:
		return nil, errors.New("no refresh token")
	}
	return toks, nil
}
