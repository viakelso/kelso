package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// A vendor MCP server's own sign-in (MCP authorization, 2025-06-18). A connector whose remote MCP server takes
// a credential of its own (manifest MCP.Slot other than "default": Notion's server takes only its own OAuth tokens or
// a workspace MCP token) has that slot filled by the owner's sign-in, run here like any OAuth flow, with what the
// server publishes instead of manifest data:
//
//   - discovery: the server's protected resource metadata (RFC 9728, the path-aware well-known URL, then the root
//     one, then the resource_metadata a 401 names), its first authorization server, and that server's metadata (RFC
//     8414, then OpenID Connect discovery), whose issuer must be the server named. It must offer PKCE with S256.
//   - the client: registered dynamically (RFC 7591) as a public client with the gateway's callback, for each sign-in;
//     a server without dynamic registration is refused with that reason, unless the manifest says its sign-in uses
//     the connection's app client (manifest MCP.Client "app": Slack's server registers no clients). That client is
//     the app slot's, confidential, authenticated as the metadata says (client_secret_post, else Basic); its secret
//     is read from the app slot for every token request and never stored with the tokens (Client.App).
//   - the authorization: the authorization code flow with PKCE (S256) and the resource parameter (RFC 8707) naming
//     the MCP server, the state and callback routing of every other flow.
//   - the fence: the token endpoint (which receives the code, the verifier and later the refresh token) and the
//     registration endpoint must lie inside the connection's fence of the MCP slot or its "oauth" fence, as the
//     manifest's token URL must for every other flow. Metadata requests carry no secret; they go through the same
//     netguard dialer. The authorization endpoint is only shown to the person signing in.
//
// The tokens are stored in the MCP slot as an OAuth credential (store.KindOAuth2) together with the client and the
// token endpoint (Tokens.Client), so a refresh needs neither the manifest nor the app slot. They are injected only
// into the MCP server's requests (outbound: Tokens.Client marks them as the server's own).

// MaxMetadata bounds a metadata or registration answer.
const MaxMetadata = 64 << 10

// Client is the OAuth client an MCP server's sign-in registered, with the endpoint and resource its tokens renew at.
// Its secret, when the server issued one, is a secret like the tokens.
type Client struct {
	TokenURL string `cbor:"tu"`
	ID       string `cbor:"id"`
	Secret   []byte `cbor:"cs,omitempty"`
	Auth     string `cbor:"au,omitempty"` // "none", "post" or "basic"
	Resource string `cbor:"rs,omitempty"`
	// App says the client is the connection's app (the app slot): its id and secret are read from there for each
	// token request, and Secret stays empty.
	App bool `cbor:"ap,omitempty"`
}

// Errors of discovery and registration. They name what was missing, never content the server wrote.
var (
	errNoMetadata     = errors.New("the MCP server publishes no OAuth metadata (protected resource metadata)")
	errNoAuthServer   = errors.New("the MCP server names no usable authorization server")
	errASMetadata     = errors.New("the authorization server's metadata is missing or doesn't name itself as issuer")
	errNoPKCE         = errors.New("the authorization server doesn't offer PKCE with S256")
	errNoRegistration = errors.New("the authorization server offers no dynamic client registration, so kelso can't register a client for this sign-in")
	errRegistration   = errors.New("the authorization server refused the client registration")
)

// mcpAuth is the discovered sign-in of an MCP server.
type mcpAuth struct {
	authorize, token, register netguard.Target
	resource                   string
	issuer                     string   // the authorization server's metadata issuer, as it names itself
	issRequired                bool     // authorization_response_iss_parameter_supported (RFC 9207)
	scopes                     []string // the server's scopes_supported (resource metadata), nil if none
	secretAuth                 string   // how a confidential client authenticates at the token endpoint: post or basic
}

// ownMCPSlot reports whether slot is the manifest's MCP server's own slot (not the connection's own sign-in).
func ownMCPSlot(m manifest.Manifest, slot string) bool {
	return slot != "" && m.MCPTokenSlot() == slot
}

// mcpFences are the fences the endpoints of an MCP server's sign-in must lie in.
func mcpFences(rec brokerlocal.ConnectionRecord, slot string) [][]brokerlocal.FenceEntry {
	return [][]brokerlocal.FenceEntry{rec.Fence[slot], rec.Fence[brokerlocal.SlotOAuth]}
}

func inAny(fences [][]brokerlocal.FenceEntry, t netguard.Target) bool {
	return slices.ContainsFunc(fences, func(f []brokerlocal.FenceEntry) bool { return brokerlocal.InFence(f, t) })
}

// record returns a connection's record and manifest for an authorization into slot (lookup without the variant).
func (m *Manager) record(con, slot string) (brokerlocal.ConnectionRecord, *state.Manifest, error) {
	rec, ok, err := m.c.State.Record(con)
	switch {
	case err != nil:
		return rec, nil, refusal(grant.RefusalStoreUnavailable, "")
	case !ok:
		return rec, nil, refusal(grant.RefusalConnectionUnknown, "")
	case brokerlocal.IsAppSlot(slot) || slot == brokerlocal.SlotOAuth || !slices.Contains(rec.Slots, slot):
		return rec, nil, refusal(grant.RefusalRequestMismatch, "slot")
	case rec.Status != brokerlocal.StatusActive:
		return rec, nil, refusal(grant.RefusalCeilingDenied, "connection disabled")
	}
	mf, ok := m.c.State.Manifests().Get(rec.Connector, rec.Major)
	if !ok {
		return rec, nil, refusal(grant.RefusalRouteMismatch, "manifest")
	}
	return rec, mf, nil
}

// beginMCP starts the sign-in of a connection's MCP server into its own slot.
func (m *Manager) beginMCP(ctx context.Context, rec brokerlocal.ConnectionRecord, mf *state.Manifest, slot string,
	scopes []string, source string, consumer store.Consumer) (Begun, error) {
	// Room for the authorization first, reserved at once: a sign-in refused for it neither asks the server anything
	// nor registers a client with it, even when another one begins at the same moment.
	named := slices.Clone(scopes)
	room, err := m.reserve(rec.ID)
	if err != nil {
		return Begun{}, err
	}
	defer room.release()
	srv := mf.Manifest.MCPSignInServer()
	if srv == nil {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "slot")
	}
	appClient, appID := srv.Client == manifest.MCPClientApp, ""
	if appClient {
		var ok bool
		if appID, ok, err = m.appClientID(rec, slot); err != nil {
			return Begun{}, err
		} else if !ok && m.c.Apps != nil {
			return Begun{}, m.noApp(rec, slot)
		} else if !ok {
			return Begun{}, refusal(grant.RefusalChangeRequired, "the MCP server's sign-in uses the connection's OAuth app, and the app slot holds none")
		}
	}
	d, err := m.discover(ctx, rec, slot, srv.URL, appClient)
	if err != nil {
		return Begun{}, err
	}
	if len(scopes) == 0 {
		scopes = slices.Clone(srv.Scopes)
	}
	if len(scopes) > 64 {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "too many scopes")
	}
	for _, s := range scopes {
		if plain(s, 256) == "" { // one scope token each: a space would ask for scopes no one named
			return Begun{}, refusal(grant.RefusalRequestMismatch, "scope")
		}
		if d.scopes != nil && !slices.Contains(d.scopes, s) {
			return Begun{}, refusal(grant.RefusalRequestMismatch, "scope the MCP server doesn't list")
		}
	}
	if len(scopes) == 0 {
		scopes = slices.Clone(d.scopes)
	}
	scopes = slices.Compact(slices.Sorted(slices.Values(scopes)))
	redirect := m.RedirectURI()
	var cl Client
	if appClient {
		cl = Client{TokenURL: d.token.String(), ID: appID, Auth: d.secretAuth, App: true}
	} else if cl, err = m.registerClient(ctx, d, redirect); err != nil {
		return Begun{}, err
	}
	cl.Resource = d.resource
	st := m.c.BrokerID + "." + rec.ID + "." + stateSlot(slot) + random(16)
	verifier := random(32)
	sum := sha256.Sum256([]byte(verifier))
	au := d.authorize
	q, err := url.ParseQuery(au.RawQuery)
	if err != nil {
		return Begun{}, refusal(grant.RefusalRequestMismatch, "authorization endpoint")
	}
	own := url.Values{"response_type": {"code"}, "client_id": {cl.ID}, "redirect_uri": {redirect}, "state": {st},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"resource": {d.resource}}
	if len(scopes) > 0 {
		own.Set("scope", strings.Join(scopes, " "))
	} else {
		q.Del("scope")
	}
	for k, v := range own {
		q[k] = v
	}
	au.RawQuery = q.Encode()
	gen, err := m.c.State.NewGeneration()
	if err != nil {
		clear(cl.Secret)
		return Begun{}, refusal(grantCode(err), "")
	}
	consent, err := m.c.State.NewConsent(consumer, gen)
	if err != nil {
		clear(cl.Secret)
		return Begun{}, refusal(grantCode(err), "")
	}
	if err := m.addPending(st, pendingAuth{con: rec.ID, generation: gen, slot: slot, source: source, verifier: verifier, scopes: scopes, named: named,
		redirect: redirect, rec: rec, client: &cl, consumer: consumer, consent: consent, clientID: cl.ID, issuer: d.issuer, issRequired: d.issRequired}, room); err != nil {
		clear(cl.Secret)
		return Begun{}, err
	}
	return Begun{AuthorizeURL: au.String(), State: st, ClientID: cl.ID, Scopes: scopes, Generation: gen}, nil
}

// completeMCP exchanges the code of an MCP server's sign-in and commits the tokens, with its client, to the slot.
func (m *Manager) completeMCP(ctx context.Context, p pendingAuth, code string) (state.Committed, error) {
	defer clear(p.client.Secret)
	rec, mf, err := m.record(p.con, p.slot)
	if err != nil {
		return state.Committed{}, err
	}
	if !state.SameDestination(p.rec, rec) {
		return state.Committed{}, refusal(grant.RefusalRequestMismatch, "the connection changed since the sign-in began: start again")
	}
	var who identity
	if s := mf.Manifest.MCPSignInServer(); s != nil && len(s.Identity) > 0 && ownMCPSlot(mf.Manifest, p.slot) {
		who = identity{pointers: s.Identity, lower: mf.Manifest.Account != nil && mf.Manifest.Account.Lower}
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {p.redirect},
		"code_verifier": {p.verifier}, "resource": {p.client.Resource}}
	is, err := m.clientRequest(ctx, rec, p.slot, *p.client, form, who)
	if _, refused := errors.AsType[*grant.Error](err); refused { // nothing was sent
		return state.Committed{}, err
	}
	if err != nil {
		if errors.Is(err, ErrFence) {
			return state.Committed{}, refusal(grant.RefusalFenceViolation, "token endpoint")
		}
		if r := unreachable(err); r != nil {
			return state.Committed{}, r
		}
		return state.Committed{}, refusal(exchangeRefusal(err), "code exchange")
	}
	defer is.tokens.Clear()
	if len(who.pointers) > 0 {
		// mcp.identity: the sign-in must be the connection's account. Nothing is stored otherwise; the tokens lapse
		// unused.
		switch {
		case rec.Account == "":
			return state.Committed{}, refusal(grant.RefusalAccountProbeFailed,
				"the connection has no account yet: give it its credential (or sign it in) first, then sign in to the MCP server as the same account")
		case is.account == "":
			return state.Committed{}, refusal(grant.RefusalAccountProbeFailed, "the sign-in's answer doesn't say who signed in")
		case is.account != rec.Account:
			return state.Committed{}, refusal(grant.RefusalAccountMismatch,
				"the MCP sign-in is another account than the connection's: sign in as the connection's own account, the same user in the same workspace (a bot connection's account is the bot, which can't sign in)")
		}
	}
	is.tokens.Client = p.client
	secret, err := EncodeTokens(is.tokens)
	if err != nil {
		return state.Committed{}, refusal(grant.RefusalUpstreamError, "token answer")
	}
	defer clear(secret)
	scopes := is.shownScopes(mf.Manifest, true, p.named, is.grantedOr(p.scopes))
	res, err := m.c.State.CommitCredential(ctx, state.Commit{Connection: p.con, Slot: p.slot, Kind: store.KindOAuth2,
		App: &is.app, Consumer: p.consumer, Consent: p.agreed(is.app, scopes, ownScopes(mf.Manifest, p.client)),
		Secret: secret, ExpiresAt: is.expires, Scopes: scopes, Source: p.source, Destination: m.c.State.Destination(p.rec),
		AccountChecked: len(who.pointers) > 0, Generation: p.generation})
	if err != nil {
		return state.Committed{}, commitRefusal(err)
	}
	if res.ClientID == "" {
		res.ClientID = p.client.ID
	}
	return res, nil
}

// clientRequest posts a token request for an MCP server's client after checking its endpoint against the fences.
// The connection's app client (Client.App) is read from the app slot here.
func (m *Manager) clientRequest(ctx context.Context, rec brokerlocal.ConnectionRecord, slot string, cl Client,
	form url.Values, who identity) (issued, error) {
	t, err := netguard.ParseURL(cl.TokenURL)
	if err != nil || !inAny(mcpFences(rec, slot), t) {
		return issued{}, ErrFence
	}
	post := func(a app) (issued, error) {
		o := &manifest.OAuth{TokenURL: cl.TokenURL, ClientAuth: cl.Auth}
		if cl.Auth == "none" || cl.Auth == "" {
			form.Set("client_id", a.id)
			o.ClientAuth = "none"
		}
		return m.postToken(ctx, t, o, nil, a, form, who)
	}
	var is issued
	if cl.App {
		is, err = m.withApp(ctx, rec, slot, cl.ID, post)
	} else {
		is, err = post(app{id: cl.ID, cred: store.Credential{Kind: store.KindOAuth2, Secret: store.NewSecret(cl.Secret)}}) // the server's own client
	}
	is.app.ID = serviceApp(rec, is.app.ID)
	return is, err
}

// discover reads the MCP server's protected resource metadata and its authorization server's metadata. appClient
// says the sign-in uses the connection's app client, so the authorization server needs no registration endpoint.
func (m *Manager) discover(ctx context.Context, rec brokerlocal.ConnectionRecord, slot, server string, appClient bool) (mcpAuth, error) {
	srv, err := netguard.ParseURL(server)
	if err != nil {
		return mcpAuth{}, refusal(grant.RefusalRequestMismatch, "MCP server url")
	}
	var prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		Scopes               []string `json:"scopes_supported"`
	}
	ok := false
	origin := "https://" + srv.Authority()
	for _, u := range resourceMetadataURLs(srv) {
		if err = m.getJSON(ctx, u, origin, &prm); err == nil && sameResource(prm.Resource, srv) {
			ok = true
			break
		}
	}
	if !ok {
		if r := unreachable(err); r != nil {
			return mcpAuth{}, r
		}
		if u, found := m.challengeMetadata(ctx, srv); found && m.getJSON(ctx, u, "", &prm) == nil && sameResource(prm.Resource, srv) {
			ok = true
		}
	}
	if !ok {
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errNoMetadata.Error())
	}
	if len(prm.AuthorizationServers) == 0 {
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errNoAuthServer.Error())
	}
	issuer, err := parseOrigin(prm.AuthorizationServers[0])
	if err != nil || issuer.RawQuery != "" {
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errNoAuthServer.Error())
	}
	var as struct {
		Issuer        string   `json:"issuer"`
		Authorize     string   `json:"authorization_endpoint"`
		Token         string   `json:"token_endpoint"`
		Registration  string   `json:"registration_endpoint"`
		PKCE          []string `json:"code_challenge_methods_supported"`
		ResponseTypes []string `json:"response_types_supported"`
		ISS           bool     `json:"authorization_response_iss_parameter_supported"`
		AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
	}
	// The MCP server's answer named this host: a refusal repeats it only when the connection's fence has it too.
	fences := mcpFences(rec, slot)
	target := "the authorization server of " + origin
	if inAny(fences, issuer) {
		target = "https://" + issuer.Authority()
	}
	ok = false
	for _, u := range authServerMetadataURLs(issuer) {
		as.Issuer = ""
		if err = m.getJSON(ctx, u, target, &as); err == nil && strings.TrimSuffix(as.Issuer, "/") == strings.TrimSuffix(issuer.String(), "/") {
			ok = true
			break
		}
	}
	if !ok {
		if r := unreachable(err); r != nil {
			return mcpAuth{}, r
		}
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errASMetadata.Error())
	}
	if !slices.Contains(as.PKCE, "S256") {
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errNoPKCE.Error())
	}
	out := mcpAuth{resource: prm.Resource, scopes: plainScopes(prm.Scopes), issuer: as.Issuer, issRequired: as.ISS,
		secretAuth: "basic"} // RFC 8414 2: client_secret_basic when the metadata names no method
	if slices.Contains(as.AuthMethods, "client_secret_post") && !slices.Contains(as.AuthMethods, "client_secret_basic") {
		out.secretAuth = "post"
	}
	if out.authorize, err = netguard.ParseURL(as.Authorize); err != nil {
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errASMetadata.Error())
	}
	if out.token, err = netguard.ParseURL(as.Token); err != nil {
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errASMetadata.Error())
	}
	if appClient {
		if !inAny(fences, out.token) {
			return mcpAuth{}, refusal(grant.RefusalFenceViolation, "the authorization server's token endpoint is "+
				"outside the connection's fence (the connector's manifest lists where its MCP sign-in may go)")
		}
		return out, nil
	}
	if as.Registration == "" {
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errNoRegistration.Error())
	}
	if out.register, err = netguard.ParseURL(as.Registration); err != nil {
		return mcpAuth{}, refusal(grant.RefusalUpstreamError, errNoRegistration.Error())
	}
	if !inAny(fences, out.token) || !inAny(fences, out.register) {
		return mcpAuth{}, refusal(grant.RefusalFenceViolation, "the authorization server's token or registration "+
			"endpoint is outside the connection's fence (the connector's manifest lists where its MCP sign-in may go)")
	}
	return out, nil
}

// plainScopes keeps the scope names that are plain tokens, at most 64; nil when none.
func plainScopes(in []string) []string {
	var out []string
	for _, s := range in {
		if s = plain(s, 256); s != "" && len(out) < 64 {
			out = append(out, s)
		}
	}
	return out
}

// sameResource reports whether the metadata's resource names the server: its URL, or a URL it lies under (the
// origin, or a path prefix at a segment boundary).
func sameResource(resource string, srv netguard.Target) bool {
	r, err := parseOrigin(resource)
	if err != nil || r.RawQuery != "" || r.Authority() != srv.Authority() {
		return false
	}
	p := strings.TrimSuffix(r.Path, "/")
	return p == "" || srv.Path == p || strings.HasPrefix(srv.Path, p+"/")
}

// parseOrigin parses an https URL that may be a bare origin ("https://mcp.notion.com"), as issuers and resource
// identifiers often are.
func parseOrigin(s string) (netguard.Target, error) {
	if rest, ok := strings.CutPrefix(s, "https://"); ok && !strings.ContainsAny(rest, "/?#") {
		s += "/"
	}
	return netguard.ParseURL(s)
}

// resourceMetadataURLs are the well-known URLs of a server's protected resource metadata (RFC 9728 3.1): the
// path-aware one first, then the root one.
func resourceMetadataURLs(srv netguard.Target) []string {
	base := "https://" + srv.Authority() + "/.well-known/oauth-protected-resource"
	if p := strings.TrimSuffix(srv.Path, "/"); p != "" {
		return []string{base + p, base}
	}
	return []string{base}
}

// authServerMetadataURLs are the metadata URLs of an issuer (RFC 8414 3.1, OpenID Connect discovery): with a path,
// the path-inserted forms and then the appended one.
func authServerMetadataURLs(issuer netguard.Target) []string {
	origin := "https://" + issuer.Authority()
	p := strings.TrimSuffix(issuer.Path, "/")
	if p == "" {
		return []string{origin + "/.well-known/oauth-authorization-server", origin + "/.well-known/openid-configuration"}
	}
	return []string{origin + "/.well-known/oauth-authorization-server" + p, origin + "/.well-known/openid-configuration" + p,
		origin + p + "/.well-known/openid-configuration"}
}

// challengeMetadata asks the server without a credential and reads the resource_metadata of its 401 challenge.
func (m *Manager) challengeMetadata(ctx context.Context, srv netguard.Target) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.String(), nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", m.c.UserAgent)
	resp, err := m.c.HTTP.Do(req)
	if err != nil {
		return "", false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxMetadata))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return "", false
	}
	for _, h := range resp.Header.Values("WWW-Authenticate") {
		if u, ok := authParam(h, "resource_metadata"); ok {
			if _, err := netguard.ParseURL(u); err == nil {
				return u, true
			}
		}
	}
	return "", false
}

// authParam returns a quoted or token parameter of a challenge (RFC 9110 11.6.1), loosely: name="value" or
// name=value, the first one.
func authParam(h, name string) (string, bool) {
	for {
		i := strings.Index(strings.ToLower(h), name+"=")
		if i < 0 {
			return "", false
		}
		if i > 0 && h[i-1] != ' ' && h[i-1] != ',' && h[i-1] != '\t' {
			h = h[i+len(name)+1:]
			continue
		}
		v := h[i+len(name)+1:]
		if strings.HasPrefix(v, `"`) {
			end := strings.IndexByte(v[1:], '"')
			if end < 0 {
				return "", false
			}
			return v[1 : end+1], true
		}
		if end := strings.IndexAny(v, ", \t"); end >= 0 {
			v = v[:end]
		}
		return v, v != ""
	}
}

// getJSON fetches a metadata document: GET with no credential, no redirect, 2xx JSON within MaxMetadata.
// target names the host in the error when no connection to it came about (do).
func (m *Manager) getJSON(ctx context.Context, u, target string, into any) error {
	t, err := netguard.ParseURL(u)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", m.c.UserAgent)
	resp, err := m.do(req, target)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxMetadata+1))
	if err != nil || len(raw) > MaxMetadata || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errors.New("metadata")
	}
	return json.Unmarshal(raw, into)
}

// registerClient registers a public client for the gateway's callback (RFC 7591). A server that insists on a
// confidential client answers a secret and its authentication method, which the client keeps.
func (m *Manager) registerClient(ctx context.Context, d mcpAuth, redirect string) (Client, error) {
	body, _ := json.Marshal(map[string]any{
		"client_name": "kelso", "redirect_uris": []string{redirect}, "token_endpoint_auth_method": "none",
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.register.String(), bytes.NewReader(body))
	if err != nil {
		return Client{}, refusal(grant.RefusalUpstreamError, errRegistration.Error())
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", m.c.UserAgent)
	resp, err := m.do(req, "https://"+d.register.Authority())
	if err != nil {
		if r := unreachable(err); r != nil {
			return Client{}, r
		}
		return Client{}, refusal(grant.RefusalUpstreamError, errRegistration.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxMetadata+1))
	if err != nil || len(raw) > MaxMetadata || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Client{}, refusal(grant.RefusalUpstreamError, errRegistration.Error())
	}
	defer clear(raw)
	var ans struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
		Auth   string `json:"token_endpoint_auth_method"`
	}
	err = json.Unmarshal(raw, &ans)
	defer clearString(&ans.Secret)
	if err != nil || plain(ans.ID, 512) == "" {
		return Client{}, refusal(grant.RefusalUpstreamError, errRegistration.Error())
	}
	cl := Client{TokenURL: d.token.String(), ID: ans.ID, Auth: "none"}
	if ans.Secret != "" {
		cl.Secret = []byte(ans.Secret)
		switch ans.Auth {
		case "client_secret_post":
			cl.Auth = "post"
		default: // RFC 7591 2: client_secret_basic is the default
			cl.Auth = "basic"
		}
	}
	return cl, nil
}

// stateSlot marks a state begun for a slot other than the default, so a gateway that didn't begin the flow (or the
// local operator's flow) routes its code back for that slot: "<slot>~" before the random part.
func stateSlot(slot string) string {
	if slot == brokerlocal.SlotDefault {
		return ""
	}
	return slot + "~"
}
