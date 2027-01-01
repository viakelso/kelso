package outbound

// Steps 10 and 11 for file steps (docs/design/25-files.md#grant-and-verification and #following-redirects).
//
// The broker follows a file step's redirects itself, one fresh request per hop: the transport follows none,
// decompresses nothing (DisableCompression) and has no cookie jar. Each hop is placed (filehost.go), checked by the
// SSRF guard (the netguard dialer resolves and checks the address of every hop, so a host that resolves to a
// private address on a later lookup is blocked like any other), and sent with the credential only where the
// per-hop rule allows it. Requests ask for Accept-Encoding: identity and never carry Range. A path credential
// refuses every redirect. Errors name the step, never a URL: a hop's path and query may be a bearer link.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync/atomic"

	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// fileClient sends one hop and returns its answer, never following a redirect.
func (o *Outbound) fileClient() *http.Client {
	return &http.Client{Transport: o.transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// download is one file step in progress.
type download struct {
	o     *Outbound
	c     verify.FileCall
	place fileHosts
	resp  *verify.FileResponse
	cred  *store.Credential
	v     manifest.AuthVariant
	left  bool // a hop went to a host the credential may not go to
}

// Download implements verify.FileOutbound.
func (o *Outbound) Download(ctx context.Context, c verify.FileCall) (*verify.FileResponse, error) {
	if c.Manifest == nil || c.Manifest.Router == nil {
		return nil, fail(grant.RefusalUpstreamError, false, "no manifest")
	}
	if c.Method != http.MethodGet && c.Method != http.MethodHead {
		return nil, fail(grant.RefusalRouteMismatch, false, "a file step is a GET")
	}
	t, err := netguard.ParseURL(c.URL)
	if err != nil && c.SendPath != "" {
		// A presigned path step 8 matched canonically: every check below uses the canonical t, the request line
		// t.SendPath (byte-exact).
		if t, err = netguard.ParseSignedURL(c.URL); err == nil && t.SendPath != c.SendPath {
			err = errors.New("send path differs")
		}
	}
	if err != nil {
		return nil, fail(grant.RefusalFenceViolation, false, "first hop does not parse")
	}
	d := &download{o: o, c: c, resp: &verify.FileResponse{Hosts: []string{receipts.Host(t)}}}
	defer func() {
		if d.cred != nil {
			d.cred.Secret.Clear()
		}
	}()
	if d.place, err = resolveFileHosts(c); err != nil {
		return d.resp, fail(grant.RefusalUpstreamError, false, "file hosts do not resolve")
	}
	// Step 10 for the first hop.
	if !d.place.firstHop(t) {
		return d.resp, fail(grant.RefusalFenceViolation, false, "first hop outside the fence and the route's file host")
	}
	err = d.run(ctx, t)
	return d.resp, err
}

// run sends the hops of the step, from t.
func (d *download) run(ctx context.Context, t netguard.Target) error {
	client := d.o.fileClient()
	method := d.c.Method
	for hop := 0; ; hop++ {
		sentBefore := hop > 0 // a request already reached the service
		if err := d.o.checkRecordHost(ctx, d.c.Record, d.c.Slot, t); err != nil {
			if sentBefore {
				return fail(grant.RefusalRedirectRefused, true, "redirect target blocked by the address check")
			}
			return err
		}
		if sentBefore && d.o.providerRule(d.c.Call) != nil { // the first hop is asked with its credential or slot
			return fail(grant.RefusalRedirectRefused, true, "a rule of the service began before the redirect was followed")
		}
		req, err := d.request(ctx, method, t, hop)
		if err != nil {
			return err
		}
		client.Transport = d.o.transport
		if d.cred != nil && req.Header.Get("Authorization") != "" {
			client.Transport = d.o.tokenTransport(d.c.Record.Connector, typedToken(d.cred.Kind, d.cred.Variant, d.cred.Generation), d.o.transport)
		}
		var sent atomic.Bool
		trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent.Store(true) }}
		resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if err != nil {
			code := grant.RefusalUpstreamError
			if hop > 0 && errors.Is(err, netguard.ErrBlocked) {
				code = grant.RefusalRedirectRefused
			}
			return &verify.OutboundError{Code: code, Sent: sentBefore || sent.Load(), Err: classify(err)}
		}
		d.o.providerWait(d.c.Call, resp)
		if !isRedirect(resp.StatusCode) {
			return d.final(resp)
		}
		loc := resp.Header.Get("Location")
		_ = resp.Body.Close()
		next, err := d.redirect(t, loc, hop)
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusSeeOther && method != http.MethodHead {
			method = http.MethodGet
		}
		t = next
		d.resp.Hosts = append(d.resp.Hosts, receipts.Host(t))
	}
}

// request builds hop number hop to t: the gateway's allowed request headers on the first hop, only Accept on later
// ones; the manifest's fixed headers on hosts of the service; Accept-Encoding: identity, never Range; the
// credential where the per-hop rule allows it.
func (d *download) request(ctx context.Context, method string, t netguard.Target, hop int) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, t.SendURL(), nil)
	if err != nil {
		return nil, fail(grant.RefusalUpstreamError, hop > 0, "request")
	}
	m := d.c.Manifest.Manifest
	if hop == 0 {
		allowed := DefaultRequestHeaders
		if h := m.Headers; h != nil && len(h.Request) > 0 {
			allowed = slices.Clone(h.Request)
		}
		for _, name := range allowed {
			for _, val := range d.c.Header.Values(name) {
				req.Header.Add(name, val)
			}
		}
	} else if a := d.c.Header.Values("Accept"); len(a) > 0 {
		req.Header["Accept"] = slices.Clone(a)
	}
	service := d.place.credentialHost(t)
	if service {
		setFixed(req.Header, m.Headers)
	}
	req.Header.Del("Range")
	req.Header.Del("Content-Type")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", d.o.c.userAgent())
	if !service || d.left {
		if hop == 0 {
			if err := d.o.permitSlot(ctx, d.c.Call); err != nil {
				return nil, err
			}
		}
		d.left = true
		return req, nil
	}
	if err := d.inject(ctx, req); err != nil {
		return nil, err
	}
	return req, nil
}

// inject puts the slot's credential into req (fetched once per step). A file route of a connector whose API takes
// its credential in the path gets the manifest's files.path prefix instead ("/file/bot<secret>").
func (d *download) inject(ctx context.Context, req *http.Request) error {
	if d.cred == nil {
		cred, err := d.o.credential(ctx, d.c.Call)
		if err != nil {
			return credentialFailure(err)
		}
		d.cred = &cred
	}
	m := d.c.Manifest.Manifest
	injected, err := attach(req, *d.cred, func(token []byte) ([][]byte, error) {
		var ok bool
		if d.v, ok = variantFor(m, d.cred.Kind, token); !ok {
			return nil, errNoVariant
		}
		if d.v.Kind == manifest.AuthPath {
			return injectFilePath(req, m.Files, token)
		}
		return inject(req, d.v, token)
	})
	if err != nil {
		return err
	}
	d.resp.Injected = append(d.resp.Injected, injected...)
	return nil
}

// injectFilePath puts a path credential in front of a file route's path, with the manifest's files.path prefix:
// "/<prefix><secret>/<path>". The secret is refused, never escaped, unless every byte is URL-safe.
func injectFilePath(req *http.Request, f *manifest.Files, token []byte) ([][]byte, error) {
	if f == nil || f.Path == nil || !manifest.ValidFilePathPrefix(f.Path.Prefix) || !manifest.PathSecretOK(token) ||
		!strings.HasPrefix(req.URL.Path, "/") {
		return nil, errors.New("no path credential for file routes")
	}
	tok := slices.Clone(token)
	seg := "/" + f.Path.Prefix + string(tok)
	req.URL.Path = seg + req.URL.Path
	if req.URL.RawPath != "" {
		req.URL.RawPath = seg + req.URL.RawPath
	}
	return [][]byte{tok}, nil
}

func isRedirect(st int) bool {
	switch st {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	}
	return false
}
