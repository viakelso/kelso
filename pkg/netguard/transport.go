package netguard

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// NewTransport returns an http.Transport that connects only through d, with no proxy (a proxy would hide the
// upstream from the dial check) and conservative timeouts. TLS verification uses the
// request's host name. Callers may adjust the timeouts and pool sizes, but must keep Proxy nil and DialContext
// set to d.DialContext.
func NewTransport(d *Dialer) *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
	}
}

// ErrRedirect is wrapped by every redirect RedirectPolicy refuses.
var ErrRedirect = errors.New("netguard: redirect refused")

// MaxRedirects is the number of redirects RedirectPolicy follows before it refuses.
const MaxRedirects = 5

// RedirectPolicy returns an http.Client CheckRedirect function (06 Verification order, step 11). It refuses a
// redirect whose target is not a valid URL (ParseURL), changes the authority (host or port) of the original
// request, or comes after MaxRedirects redirects; otherwise it calls check with the parsed target, which must
// apply the slot's fence (brokerlocal.InFence). A nil check refuses every redirect. The errors never contain the
// target's query string.
func RedirectPolicy(check func(Target) error) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if check == nil {
			return fmt.Errorf("%w: redirects are not followed", ErrRedirect)
		}
		if len(via) >= MaxRedirects {
			return fmt.Errorf("%w: more than %d redirects", ErrRedirect, MaxRedirects)
		}
		t, err := ParseURL(req.URL.String())
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRedirect, err)
		}
		if len(via) > 0 {
			orig, err := ParseURL(via[0].URL.String())
			if err != nil || orig.Authority() != t.Authority() {
				return fmt.Errorf("%w: cross-origin redirect to %s", ErrRedirect, t.Redacted())
			}
		}
		if err := check(t); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrRedirect, t.Redacted(), err)
		}
		return nil
	}
}
