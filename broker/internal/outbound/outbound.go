// Package outbound is the broker's side of steps 10 and 11 (06 Outbound, 06 Verification order) and the identity
// probe (06 Identity probe):
//
//   - step 10: the URL must lie inside the slot's resolved fence from the connection record (never anything sent
//     with the request); the host is resolved and every address checked by the netguard dialer, which connects only
//     to a checked address (SSRF guard, resolver pinning);
//   - step 11: the request is sent with only the connector's allowed request headers, the credential injected as the
//     manifest's auth variant says (an OAuth access token renewed first when it is about to expire, and once more
//     after a 401), no proxy, no cross-host redirects (same-host ones only when the grant allows them, each
//     re-checked against the fence), no transparent decompression, and a capped response body.
//
// The response keeps only the connector's allowed response headers (plus a fixed baseline). Every secret value the
// outbound injected, and every other secret value of the connection (its other slots' credentials, a live socket
// ticket; secrets.go), is returned in Response.Injected, so step 12's leak scan replaces echoes of any of them.
//
// Errors are *verify.OutboundError with the refusal code and Sent, which says whether any request byte may have
// reached the service. Their causes never carry the URL (its query or path may hold an injected credential), the
// credential or the request body.
package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// DefaultRequestHeaders pass when a connector's manifest names no request allow-list.
var DefaultRequestHeaders = []string{"Accept", "Content-Type", "If-Match", "If-None-Match", "If-Modified-Since"}

// BaselineResponseHeaders are kept on every response, in addition to the manifest's list. Content-Encoding stays
// so step 12 can decode (or refuse) a coded body; it is removed after decoding.
var BaselineResponseHeaders = []string{"Content-Type", "Content-Encoding", "Content-Language", "Cache-Control",
	"Date", "Etag", "Last-Modified", "Location", "Retry-After"}

// Config configures New and Client.
type Config struct {
	Groups *ceiling.Groups // optional pool-wide provider cooldowns
	// Dialer is the SSRF guard every connection goes through. Required.
	Dialer *netguard.Dialer
	// RootCAs verifies service certificates; nil uses the system roots.
	RootCAs *x509.CertPool
	// UserAgent is sent with every request (GitHub refuses requests without one). Default "kelso-broker".
	UserAgent string
	// ResponseHeaderTimeout bounds the wait for response headers (default 30 s); the grant's lim.tmo bounds the whole
	// call through the context.
	ResponseHeaderTimeout time.Duration
	// Log receives warnings that carry no secret (a connection with more secret values than leakscan.MaxSecrets).
	// Default slog.Default().
	Log *slog.Logger
	// Now is the clock that a rule of the service begins by (state.ProviderRule); default time.Now.
	Now func() time.Time
	// Apps are the host's OAuth apps, as oauth.Config.Apps: their secrets are removed from answers like the connection's own.
	Apps oauth.HostApps
	// SignInServer supplies current pool admission for typed Mattermost/GitLab tokens. Nil leaves ordinary brokers unchanged.
	SignInServer func(service, origin string) ServerAdmission
}

func (c Config) userAgent() string {
	if c.UserAgent == "" {
		return "kelso-broker"
	}
	return c.UserAgent
}

// transport returns the guarded transport: the netguard dialer, no proxy, no transparent decompression.
func transport(c Config) *http.Transport {
	t := netguard.NewTransport(c.Dialer)
	t.TLSClientConfig = &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12}
	t.DisableCompression = true
	if c.ResponseHeaderTimeout > 0 {
		t.ResponseHeaderTimeout = c.ResponseHeaderTimeout
	}
	return t
}

// Client returns an HTTP client over the guarded transport that follows no redirects, for the OAuth token
// endpoint (oauth.Config.HTTP).
func Client(c Config) *http.Client {
	return &http.Client{Transport: transport(c), CheckRedirect: func(*http.Request, []*http.Request) error {
		return netguard.ErrRedirect
	}}
}

// Refresher renews OAuth credentials (oauth.Manager).
type Refresher interface {
	Prepare(ctx context.Context, con, slot string) (store.Credential, error)
	Refresh(ctx context.Context, con, slot string, seen uint32) (store.Credential, error)
}

// Permits decides whether a credential may be used for a request (state.State).
type Permits interface {
	Permit(c store.Credential, whom []string, use appuse.Use) error
	PermitSlot(ctx context.Context, con, slot string, whom []string, use appuse.Use) error
}

// Outbound implements verify.Outbound and state.Prober. It is safe for concurrent use.
type Outbound struct {
	c         Config
	st        *store.Store
	transport *http.Transport
	refresher atomic.Pointer[Refresher]
	permits   atomic.Pointer[Permits]
	streams   streamTransports // stream.go: held requests and WebSocket upgrades
	secrets   secretCache      // secrets.go: every secret value of a connection, for the leak scan
}

// New returns an Outbound over the broker's store.
func New(c Config, st *store.Store) (*Outbound, error) {
	if c.Dialer == nil || st == nil {
		return nil, errors.New("outbound: dialer and store are required")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	o := &Outbound{c: c, st: st, transport: transport(c), streams: newStreamTransports(c)}
	st.OnGone(o.Forget)
	return o, nil
}

// SetRefresher installs the OAuth refresher (the oauth.Manager is built after the state, which needs this Outbound
// as its prober). Without one, OAuth credentials are used as stored.
func (o *Outbound) SetRefresher(r Refresher) { o.refresher.Store(&r) }

// SetPermits installs who decides about the use of credentials (the state, as for SetRefresher). Without one every request is
// refused; an identity probe needs none.
func (o *Outbound) SetPermits(p Permits) { o.permits.Store(&p) }

// permitSlot refuses a request that carries no credential, as a file host's own link does, if its slot's credential may not be
// used for it: another request that carried it made the link.
func (o *Outbound) permitSlot(ctx context.Context, c verify.Call) error {
	if err := o.providerRule(c); err != nil {
		return err
	}
	whom, use := c.Asks()
	p := o.permits.Load()
	if p == nil {
		return verify.NotPermitted(errNoPermits)
	}
	if err := (*p).PermitSlot(ctx, c.Record.ID, c.Slot, whom, use); err != nil {
		return verify.NotPermitted(err)
	}
	return nil
}

// providerRule refuses a request that a rule of the service keeps off its way (09 A provider's rule). The executor asks before it
// takes a call on; here every request asks as it goes out, so also a poll, a stream, a call that waited, one that is sent again
// and one that follows a redirect. A request whose use nobody stated is an agent's.
func (o *Outbound) providerRule(c verify.Call) error {
	if len(c.Manifest.Manifest.ProviderRules) == 0 {
		return nil
	}
	if err := state.ProviderRule(c.Manifest.Manifest, c.Grant.Act.Use, c.Way(), o.c.Now()); err != nil {
		return verify.NotPermitted(err)
	}
	return nil
}

var errNoPermits = errors.New("outbound: nobody decides about the use of credentials")

// CloseIdle closes idle service connections.
func (o *Outbound) CloseIdle() {
	o.transport.CloseIdleConnections()
	o.streams.hold.CloseIdleConnections()
	o.streams.live.CloseIdleConnections()
}

func fail(code string, sent bool, cause string) *verify.OutboundError {
	return &verify.OutboundError{Code: code, Sent: sent, Err: errors.New(cause)}
}

// credentialFailure is the refusal of a call whose credential couldn't be used: the token endpoint's refusal of its
// renewal (oauth_refresh_rejected, oauth_client_rejected: only a new sign-in or app secret fixes it), an empty slot
// (credential_missing: only an admin putting a credential in fixes it), a credential entered for another server
// (credential_moved), else upstream_error. Nothing was sent to the service.
func credentialFailure(err error) error {
	var oe *verify.OutboundError
	if errors.As(err, &oe) {
		return oe
	}
	if why, ok := state.MovedReason(err); ok {
		return &verify.OutboundError{Code: grant.RefusalCredentialMoved, Err: err, Detail: why}
	}
	var rr *state.RenewRefused
	if errors.As(err, &rr) {
		return fail(rr.Code, false, "the credential can't be renewed")
	}
	if errors.Is(err, store.ErrNotFound) {
		return fail(grant.RefusalCredentialMissing, false, "no credential in the slot")
	}
	return fail(grant.RefusalUpstreamError, false, "no usable credential in the slot")
}

// credential returns the slot's credential for a call that was checked against rec, renewed first where needed.
func (o *Outbound) credential(ctx context.Context, c verify.Call) (store.Credential, error) {
	if err := o.providerRule(c); err != nil { // before a renewal that would be for nothing
		return store.Credential{}, err
	}
	rec, slot := c.Record, c.Slot
	var cred store.Credential
	var err error
	if r := o.refresher.Load(); r != nil {
		cred, err = (*r).Prepare(ctx, rec.ID, slot)
	} else {
		cred, err = o.st.Credential(ctx, rec.ID, slot)
	}
	if err != nil {
		return store.Credential{}, err
	}
	if err := o.usable(c, cred); err != nil {
		return store.Credential{}, err
	}
	return cred, nil
}

// usable refuses cred, and clears it, if it isn't for the servers c was checked against or may not be used for c.
func (o *Outbound) usable(c verify.Call, cred store.Credential) error {
	err := o.sameServers(c.Record, c.Slot)
	if err == nil {
		err = state.CheckServers(c.Manifest.Manifest, c.Record, cred.Meta())
	}
	if err == nil && c.ExpectedMCPLineage != ([32]byte{}) {
		lineage, failure := store.MCPLineageOf(cred)
		if failure != nil || lineage != c.ExpectedMCPLineage {
			err = fail(grant.RefusalCredentialMissing, false, "the sign-in changed")
		}
	}
	if err == nil {
		err = o.permit(c, cred)
	}
	if err != nil {
		cred.Secret.Clear()
	}
	return err
}

func (o *Outbound) permit(c verify.Call, cred store.Credential) error {
	if err := o.providerRule(c); err != nil {
		return err
	}
	p := o.permits.Load()
	if p == nil {
		return verify.NotPermitted(errNoPermits)
	}
	if endsKept(c) {
		return nil
	}
	whom, use := c.Asks()
	if err := (*p).Permit(cred, whom, use); err != nil {
		return verify.NotPermitted(err)
	}
	return nil
}

// endsKept reports a call of the op that ends what the gateway keeps alive (manifest.Keep.End). It needs nobody's consent: after a
// withdrawal the gateway may renew the item no more, and the service would then act on it by itself. A read of that op counts only
// where its answer is cut down to the item (manifest.Find).
func endsKept(c verify.Call) bool {
	return c.Route != nil && c.Manifest.Manifest.Ends(c.Route.Op.ID) != "" && (c.Method != http.MethodGet && !c.Route.Route.ReadPost || c.Route.Route.Find != nil)
}

// sameServers refuses the call if the slot's fence lost a server it had when the call was checked. The operator
// can move the connection and store the new host's credential while the call waits (for a renewal, say); the call would
// take that credential to the old one. A record that is gone is no move: its credentials went with it.
func (o *Outbound) sameServers(rec brokerlocal.ConnectionRecord, slot string) error {
	var now brokerlocal.ConnectionRecord
	var ok bool
	err := o.st.View(func(tx *store.Tx) error {
		var err error
		now, ok, err = tx.Record(rec.ID)
		return err
	})
	gone := func(e brokerlocal.FenceEntry) bool {
		return !slices.ContainsFunc(now.Fence[slot], func(n brokerlocal.FenceEntry) bool { return n.Server() == e.Server() })
	}
	if err == nil && (!ok || !slices.ContainsFunc(rec.Fence[slot], gone)) {
		return nil
	}
	return fail(grant.RefusalFenceViolation, false, "the connection changed during the call")
}

// Do performs steps 10 and 11 for a call that passed steps 1–9.
func (o *Outbound) Do(ctx context.Context, c verify.Call) (*verify.Response, error) {
	if c.ProtocolStream {
		return o.do(ctx, c, o.streams.live)
	}
	return o.do(ctx, c, o.transport)
}

// do is Do over transport rt.
func (o *Outbound) do(ctx context.Context, c verify.Call, rt http.RoundTripper) (*verify.Response, error) {
	if c.Manifest == nil {
		return nil, fail(grant.RefusalUpstreamError, false, "no manifest")
	}
	// Step 10: fence and addresses, before anything else.
	t, err := netguard.ParseURL(c.URL)
	if err != nil || !brokerlocal.InFence(c.Record.Fence[c.Slot], t) {
		return nil, fail(grant.RefusalFenceViolation, false, "url outside the slot's fence")
	}
	if !c.Protocol && c.Manifest.Manifest.MCPEndpoint(t) {
		return nil, fail(grant.RefusalRouteMismatch, false, "the endpoint uses the MCP route")
	}
	if err := o.checkRecordHost(ctx, c.Record, c.Slot, t); err != nil {
		return nil, err
	}
	cred, err := o.credential(ctx, c)
	if err != nil {
		return nil, credentialFailure(err)
	}
	resp, err := o.send(ctx, c, t, cred, rt)
	if err == nil && !c.NoRetry && resp.Status == http.StatusUnauthorized && cred.Kind == store.KindOAuth2 {
		// The service refused the token without running the request: renew once and repeat, also for a write.
		if r := o.refresher.Load(); r != nil {
			if next, rerr := (*r).Refresh(ctx, c.Record.ID, c.Slot, cred.Version); rerr == nil && next.Version != cred.Version &&
				o.usable(c, next) == nil {
				injected := resp.Injected
				cred.Secret.Clear()
				cred = next
				resp, err = o.send(ctx, c, t, cred, rt)
				err = afterRequest(err)
				if resp != nil {
					resp.Injected, resp.Repeated = append(resp.Injected, injected...), true
				}
			} else if rerr == nil {
				next.Secret.Clear()
			}
		}
	}
	if resp != nil && c.TrackMCPLineage {
		lineage, failure := store.MCPLineageOf(cred)
		if failure != nil {
			cred.Secret.Clear()
			if resp.BodyStream != nil {
				_ = resp.BodyStream.Close()
			}
			return nil, fail(grant.RefusalUpstreamError, true, "the sign-in identity is unavailable")
		}
		resp.MCPLineage, resp.MCPGeneration = lineage, cred.Generation
	}
	cred.Secret.Clear()
	if resp != nil {
		resp.Injected = append(resp.Injected, o.connectionSecrets(ctx, c.Record.ID, resp.Injected)...)
	}
	return resp, err
}

// afterRequest is err of a call that sent a request before the one err is about. Its code may be one the gateway reads as
// "nothing was sent", so it becomes upstream_error. Sent stays: it is about the last request, and an HTTP API refused the one
// before without running it, so a write that didn't go out again has failed and isn't an unknown outcome. Repeated tells
// callers that can't rely on that (a remote MCP server's tool call).
func afterRequest(err error) error {
	if oe, ok := errors.AsType[*verify.OutboundError](err); ok {
		return &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: oe.Sent, Repeated: true, Err: oe}
	}
	return err
}

// checkHost is the address part of step 10: every address the host resolves to must be allowed.
func (o *Outbound) checkHost(ctx context.Context, t netguard.Target) error {
	if _, err := o.c.Dialer.Check(ctx, t.Host); err != nil {
		if errors.Is(err, netguard.ErrBlocked) {
			return fail(grant.RefusalSSRFBlocked, false, "address blocked")
		}
		return fail(grant.RefusalUpstreamError, false, "resolve failed")
	}
	return nil
}

// send builds the request with the injected credential and sends it.
func (o *Outbound) send(ctx context.Context, c verify.Call, t netguard.Target, cred store.Credential, rt http.RoundTripper) (*verify.Response, error) {
	own := oauth.OwnClient(cred)
	if own && !c.Protocol {
		return nil, fail(grant.RefusalRouteMismatch, false, "the MCP server's sign-in is for its own requests only")
	}
	var v manifest.AuthVariant
	pick := func(token []byte) error {
		var ok bool
		if own {
			// An MCP server's own sign-in: its tokens go to that server only, as the manifest's MCP header says (a
			// bearer token by default), whatever the connector's own variants are.
			v = manifest.AuthVariant{Kind: manifest.AuthBearer, Header: c.Inject}
		} else if v, ok = variantFor(c.Manifest.Manifest, cred.Kind, token); !ok {
			return errNoVariant
		} else if len(c.Variants) > 0 && !slices.Contains(c.Variants, v.ID) {
			// The MCP server doesn't take this kind of credential (Jira Data Center's token on Atlassian's Cloud server).
			return fail(grant.RefusalRouteMismatch, false, "the server doesn't take the connection's credential")
		}
		if c.Inject != nil && (v.Kind == manifest.AuthOAuth2 || v.Kind == manifest.AuthBearer || v.Kind == manifest.AuthHeader) {
			v.Header = c.Inject
		}
		return nil
	}
	var body io.Reader
	if len(c.Body) > 0 {
		body = bytes.NewReader(c.Body)
	}
	req, err := http.NewRequestWithContext(ctx, c.Method, t.String(), body)
	if err != nil {
		return nil, fail(grant.RefusalUpstreamError, false, "request")
	}
	if c.Protocol {
		// The broker's MCP client built these headers; none of them carries a credential (Authorization is set by
		// attach below, over anything here).
		for name, vals := range c.Header {
			if grant.ForbiddenHeader(name) {
				continue
			}
			for _, val := range vals {
				req.Header.Add(name, val)
			}
		}
	} else {
		allowed := DefaultRequestHeaders
		if h := c.Manifest.Manifest.Headers; h != nil && len(h.Request) > 0 {
			allowed = append(slices.Clone(h.Request), "Content-Type")
		}
		for _, name := range allowed {
			for _, val := range c.Header.Values(name) {
				req.Header.Add(name, val)
			}
		}
		setFixed(req.Header, c.Manifest.Manifest.Headers)
	}
	req.Header.Set("User-Agent", o.c.userAgent())
	injected, err := attach(req, cred, func(token []byte) ([][]byte, error) {
		if err := pick(token); err != nil {
			return nil, err
		}
		return inject(req, v, token)
	})
	if err != nil {
		return nil, err
	}
	fence := c.Record.Fence[c.Slot]
	client := &http.Client{Transport: o.tokenTransport(c.Record.Connector, typedToken(cred.Kind, cred.Variant, cred.Generation), rt), CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if !c.Protocol {
			next, err := netguard.ParseURL(r.URL.String())
			if err != nil || c.Manifest.Manifest.MCPEndpoint(next) {
				return netguard.ErrRedirect
			}
		}
		// A credential in the path is never carried to another URL, and the URL that holds it is never handed back:
		// the call fails (redirect refused) instead of returning the redirect.
		if v.Kind == manifest.AuthPath {
			return netguard.ErrRedirect
		}
		// Only a GET or HEAD is followed: step 8 checked the route, method and access of the first request only, and
		// a 307 or 308 would send a write's method and body (and the credential) to a path no route admitted.
		if uint64(len(via)) > c.Redirects || (via[0].Method != http.MethodGet && via[0].Method != http.MethodHead) {
			return http.ErrUseLastResponse // not followed: the redirect is the answer
		}
		if o.providerRule(c) != nil {
			return netguard.ErrRedirect // not the rule's refusal, which says that nothing was sent
		}
		return netguard.RedirectPolicy(func(nt netguard.Target) error {
			if !brokerlocal.InFence(fence, nt) {
				return errors.New("outside the fence")
			}
			_, err := cred.SecretFor("https://" + nt.Authority()) // the client copies the header to the next request
			return err
		})(r, via)
	}}
	var sent atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		sent.Store(true)
		if c.OnWire != nil {
			c.OnWire()
		}
	}}
	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))
	resp, err := client.Do(req)
	if err != nil {
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: sent.Load(), Err: classify(err)}
	}
	keepStream := false
	defer func() {
		if !keepStream {
			_ = resp.Body.Close()
		}
	}()
	o.providerWait(c, resp)

	maxb := c.MaxResponseBytes
	if maxb <= 0 {
		maxb = tunnelwire.DefaultMaxResponse
	}
	var rb []byte
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	keepStream = c.Protocol && c.ProtocolStream && resp.StatusCode == http.StatusOK && media == "text/event-stream" && resp.Header.Get("Content-Encoding") == ""
	if !keepStream {
		rb, err = io.ReadAll(io.LimitReader(resp.Body, maxb+1))
	}
	if err != nil {
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true, Err: classify(err)}
	}
	kept := keepHeaders(resp.Header, c.Manifest.Manifest.Headers)
	for _, k := range c.KeepResponse {
		ck := http.CanonicalHeaderKey(k)
		if vs, ok := resp.Header[ck]; ok {
			kept[ck] = slices.Clone(vs)
		}
	}
	out := &verify.Response{Status: resp.StatusCode, Header: kept, Body: rb, Injected: injected}
	if keepStream {
		out.BodyStream = resp.Body
	}
	if int64(len(rb)) > maxb {
		out.Body, out.Truncated = rb[:maxb], true
	}
	return out, nil
}

// setFixed sets the manifest's fixed headers (headers.fixed), replacing any value the gateway sent under those
// names. Lint refuses bad names and values; manifest.FixedHeaderList re-checks both (and drops names fixed twice in
// different cases), so a manifest installed without lint can't fix a credential, hop-by-hop or path-rewriting header
// or split a header line.
func setFixed(h http.Header, mh *manifest.Headers) {
	for _, kv := range manifest.FixedHeaderList(mh) {
		h.Set(kv[0], kv[1])
	}
}

// classify names a transport failure without the URL or anything from the request.
func classify(err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return errors.New("timeout")
	case errors.Is(err, context.Canceled):
		return errors.New("canceled")
	case errors.Is(err, netguard.ErrBlocked):
		return errors.New("address blocked at connect")
	case errors.Is(err, netguard.ErrRedirect):
		return errors.New("redirect refused")
	}
	var ce *tls.CertificateVerificationError
	if errors.As(err, &ce) {
		return errors.New("tls certificate not trusted")
	}
	return errors.New("connection failed")
}

// keepHeaders keeps the baseline and the manifest's response headers.
func keepHeaders(h http.Header, mh *manifest.Headers) http.Header {
	out := http.Header{}
	keep := BaselineResponseHeaders
	if mh != nil {
		keep = append(slices.Clone(keep), mh.Response...)
	}
	for _, k := range keep {
		ck := http.CanonicalHeaderKey(k)
		if vs, ok := h[ck]; ok {
			out[ck] = slices.Clone(vs)
		}
	}
	return out
}

// variantFor picks the auth variant a stored credential is injected with: an OAuth credential by the OAuth 2
// variant, a pasted token by the first token variant that can carry it (manifest.PastedVariant: a basic variant only
// "user-id:password", so Jira's Data Center token goes as a bearer token and its Cloud "email:token" with basic auth),
// or, for a connector that has only OAuth, as its access token.
func variantFor(m manifest.Manifest, kind string, token []byte) (manifest.AuthVariant, bool) {
	if kind == store.KindToken {
		if v, ok := manifest.PastedVariant(m, token); ok {
			return v, true
		}
		if slices.ContainsFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool { return v.Kind != manifest.AuthOAuth2 }) {
			return manifest.AuthVariant{}, false // a token variant exists, and none can carry this token
		}
	}
	if kind != store.KindToken && kind != store.KindOAuth2 {
		return manifest.AuthVariant{}, false
	}
	i := slices.IndexFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool { return v.Kind == manifest.AuthOAuth2 })
	if i < 0 {
		return manifest.AuthVariant{}, false
	}
	return m.Auth.Variants[i], true
}

var errNoVariant = errors.New("no auth variant for the credential")

// attach puts a credential into req, and is the only way one gets there: put receives the token the store hands out for
// the server req goes to (store.Credential.SecretFor), and returns the secret values it placed. Its error is a
// *verify.OutboundError; nothing was sent.
func attach(req *http.Request, cred store.Credential, put func(token []byte) ([][]byte, error)) ([][]byte, error) {
	token, err := oauth.AccessToken(cred, req.URL.Scheme+"://"+req.URL.Host)
	if _, moved := state.MovedReason(err); moved {
		return nil, credentialFailure(err)
	}
	if err != nil {
		return nil, fail(grant.RefusalUpstreamError, false, "credential does not decode")
	}
	injected, err := put(token)
	var oe *verify.OutboundError
	switch {
	case errors.As(err, &oe):
		return nil, oe
	case errors.Is(err, errNoVariant):
		return nil, fail(grant.RefusalUpstreamError, false, err.Error())
	case err != nil:
		return nil, fail(grant.RefusalUpstreamError, false, "credential can't be injected")
	}
	return injected, nil
}

// attachVariant is attach with the manifest's variant for the credential.
func attachVariant(req *http.Request, m manifest.Manifest, cred store.Credential) ([][]byte, error) {
	return attach(req, cred, func(token []byte) ([][]byte, error) {
		v, ok := variantFor(m, cred.Kind, token)
		if !ok {
			return nil, errNoVariant
		}
		return inject(req, v, token)
	})
}

// inject puts the credential into the request as the variant says, and returns every secret value it put there.
func inject(req *http.Request, v manifest.AuthVariant, token []byte) ([][]byte, error) {
	if len(token) == 0 || strings.ContainsAny(string(token), "\r\n\x00") {
		return nil, errors.New("bad token")
	}
	tok := slices.Clone(token)
	switch v.Kind {
	case manifest.AuthOAuth2, manifest.AuthBearer, manifest.AuthHeader:
		name, scheme := "Authorization", "Bearer"
		if v.Header != nil {
			name, scheme = v.Header.Name, v.Header.Scheme
		} else if v.Kind == manifest.AuthHeader {
			return nil, errors.New("header variant without a header")
		}
		val := string(tok)
		if scheme != "" {
			val = scheme + " " + val
		}
		req.Header.Set(name, val)
		return [][]byte{tok}, nil
	case manifest.AuthQuery:
		if v.Query == nil || v.Query.Name == "" {
			return nil, errors.New("query variant without a name")
		}
		q, err := url.ParseQuery(req.URL.RawQuery)
		if err != nil || q.Has(v.Query.Name) {
			return nil, errors.New("query already names the credential parameter")
		}
		p := url.QueryEscape(v.Query.Name) + "=" + url.QueryEscape(string(tok))
		if req.URL.RawQuery == "" {
			req.URL.RawQuery = p
		} else {
			req.URL.RawQuery += "&" + p
		}
		return [][]byte{tok}, nil
	case manifest.AuthBasic:
		enc := base64.StdEncoding.EncodeToString(tok)
		req.Header.Set("Authorization", "Basic "+enc)
		return [][]byte{tok, []byte(enc)}, nil
	case manifest.AuthPath:
		// Steps 8 and 10 ran on the path without the secret; it goes in as the first segment only now. The prefix
		// is checked again (the broker doesn't lint the manifests it loads), and the secret is refused, never
		// escaped, unless every byte is URL-safe, so it can't add a segment, a query or a dot
		// segment, and the request line carries it byte for byte (the leak scan looks for exactly these bytes).
		if v.Path == nil || !manifest.ValidPathPrefix(v.Path.Prefix) || !manifest.PathSecretOK(tok) ||
			!strings.HasPrefix(req.URL.Path, "/") {
			return nil, errors.New("path variant can't take this credential")
		}
		seg := "/" + v.Path.Prefix + string(tok)
		req.URL.Path = seg + req.URL.Path
		if req.URL.RawPath != "" {
			req.URL.RawPath = seg + req.URL.RawPath
		}
		return [][]byte{tok}, nil
	}
	return nil, errors.New("unknown auth kind")
}

// A provider's refusal belongs to the app/workspace budget, not only to the store that received it.
func (o *Outbound) providerWait(c verify.Call, resp *http.Response) {
	if resp.StatusCode != http.StatusTooManyRequests || o.c.Groups == nil || !o.c.Groups.Pooled() || c.RateGroup == "" {
		return
	}
	now := o.c.Now()
	o.c.Groups.Cooldown(c.Record.ID, c.RateGroup, now.Add(providerRetryAfter(resp.Header.Get("Retry-After"), now)))
}

const maxProviderWait = 10 * time.Minute

// A bad provider header must recover without restarting every store sharing the budget.
func providerRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
		return time.Duration(min(max(seconds, 1), uint64(maxProviderWait/time.Second))) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil && date.After(now) {
		return min(date.Sub(now), maxProviderWait)
	}
	return time.Second
}
