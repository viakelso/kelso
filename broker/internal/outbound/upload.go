package outbound

// Steps 10 and 11 for upload steps (docs/design/25-files.md#grant-and-broker).
//
// An upload step is one request: on the slot's fence, or on the route's file host when the route names one. The
// credential goes only where the per-hop rule of downloads allows it (the fence, or an inject file host of the
// slot); a cred: none host (an upload URL that is itself the bearer link) gets none. The body is the executor's
// verifying reader, sent with its Content-Length; the transport follows no redirect (a 3xx is the service's
// answer) and the step doesn't refresh an OAuth credential and retry: the body can't be sent twice.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync/atomic"

	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/tunnelwire"
)

var _ verify.UploadOutbound = (*Outbound)(nil)

// Upload implements verify.UploadOutbound.
func (o *Outbound) Upload(ctx context.Context, c verify.UploadCall) (*verify.Response, error) {
	if c.Manifest == nil || c.Manifest.Router == nil {
		return nil, fail(grant.RefusalUpstreamError, false, "no manifest")
	}
	if c.Method != http.MethodPost && c.Method != http.MethodPut {
		return nil, fail(grant.RefusalRouteMismatch, false, "an upload step is a POST or a PUT")
	}
	t, err := netguard.ParseURL(c.URL)
	if err != nil && c.SendPath != "" {
		if t, err = netguard.ParseSignedURL(c.URL); err == nil && t.SendPath != c.SendPath {
			err = errors.New("send path differs")
		}
	}
	if err != nil {
		return nil, fail(grant.RefusalFenceViolation, false, "upload url does not parse")
	}
	// Step 10: the route's file host when it names one, else the slot's fence.
	place, err := resolveFileHosts(verify.FileCall{Call: c.Call, FileHost: c.FileHost})
	if err != nil {
		return nil, fail(grant.RefusalUpstreamError, false, "file hosts do not resolve")
	}
	if c.FileHost == nil && !brokerlocal.InFence(c.Record.Fence[c.Slot], t) || !place.firstHop(t) {
		return nil, fail(grant.RefusalFenceViolation, false, "upload url outside the fence and the route's file host")
	}
	if err := o.checkHost(ctx, t); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, c.Method, t.SendURL(), c.Body)
	if err != nil {
		return nil, fail(grant.RefusalUpstreamError, false, "request")
	}
	req.ContentLength = c.ContentLength
	if c.ContentLength == 0 {
		req.Body = http.NoBody
	}
	m := c.Manifest.Manifest
	allowed := DefaultRequestHeaders
	if h := m.Headers; h != nil && len(h.Request) > 0 {
		allowed = append(slices.Clone(h.Request), "Content-Type")
	}
	for _, name := range allowed {
		for _, val := range c.Header.Values(name) {
			req.Header.Add(name, val)
		}
	}
	// The credential goes where the per-hop rule allows it; on a route's own file host, only when that host is
	// an inject host of the slot (a cred: none upload URL is the bearer link and gets nothing).
	service := place.credentialHost(t)
	if c.FileHost != nil && (!c.FileHost.Inject() || c.FileHost.SlotOf() != c.Slot) {
		service = false
	}
	if service {
		setFixed(req.Header, m.Headers)
	}
	req.Header.Set("User-Agent", o.c.userAgent())
	var injected [][]byte
	if service {
		cred, err := o.credential(ctx, c.Record.ID, c.Slot)
		if err != nil {
			return nil, credentialFailure(err)
		}
		token, err := oauth.AccessToken(cred.Kind, cred.Secret)
		if err != nil {
			clear(cred.Secret)
			return nil, fail(grant.RefusalUpstreamError, false, "credential does not decode")
		}
		v, ok := variantFor(m, cred.Kind, token)
		if !ok {
			clear(cred.Secret)
			return nil, fail(grant.RefusalUpstreamError, false, "no auth variant for the credential")
		}
		injected, err = inject(req, v, token)
		clear(cred.Secret)
		if err != nil {
			return nil, fail(grant.RefusalUpstreamError, false, "credential can't be injected")
		}
	}
	client := &http.Client{Transport: o.transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // an upload follows no redirect: the 3xx is the answer
	}}
	var sent atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent.Store(true) }}
	resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil {
		return &verify.Response{Injected: injected}, &verify.OutboundError{Code: grant.RefusalUpstreamError,
			Sent: sent.Load(), Err: classify(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	maxb := c.MaxResponseBytes
	if maxb <= 0 {
		maxb = tunnelwire.DefaultMaxResponse
	}
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxb+1))
	if err != nil {
		return &verify.Response{Injected: injected}, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true,
			Err: classify(err)}
	}
	out := &verify.Response{Status: resp.StatusCode, Header: keepHeaders(resp.Header, m.Headers), Body: rb,
		Injected: append(injected, o.connectionSecrets(ctx, c.Record.ID, injected)...)}
	if int64(len(rb)) > maxb {
		out.Body, out.Truncated = rb[:maxb], true
	}
	return out, nil
}
