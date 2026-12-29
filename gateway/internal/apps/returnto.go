package apps

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// This file is the return_to check for the approval page (docs/design/13, Approval page). An app that sends its user to
// /approve/{id} may ask to be returned to; the page offers the way back only to a URL on the origin of one of the app's
// registered redirect URIs, so the page can't be turned into an open redirect.

// maxReturnLen bounds a return_to URL.
const maxReturnLen = 2048

// ApprovalReturn is a return_to URL a page of kelso's (an approval's, the add-account link's) may offer, with the app it
// leads back to.
type ApprovalReturn struct {
	URL     string
	Origin  string
	App     core.AppID
	AppName string
}

// ReturnTo checks to against the active app the approval's requester acts with: the nearest app in the token
// lineage of the approval's family. The caller has checked that the principal may view the approval. A URL that
// isn't an absolute https URL without userinfo or fragment, or whose origin is no registered redirect URI's, is
// invalid_input, as is an approval without an active app; the detail names neither the app nor its URIs.
func (r *Registry) ReturnTo(ctx context.Context, wsp core.WorkspaceID, approval core.ApprovalID, to string) (ApprovalReturn, error) {
	u, origin, ok := returnOrigin(to)
	if !ok {
		return ApprovalReturn{}, invalid("to: an absolute https URL without userinfo or fragment")
	}
	var app store.ApprovalRequesterAppRow
	found := false
	if err := r.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalRequesterApp(ctx, string(wsp), string(approval))
		if err == nil && len(rows) > 0 {
			app, found = rows[0], true
		}
		return err
	}); err != nil {
		return ApprovalReturn{}, err
	}
	if !found || app.Status != StatusActive {
		return ApprovalReturn{}, invalid("to: this approval's requester has no registered app to return to")
	}
	if !registeredOrigin(app.RedirectUris, origin) {
		return ApprovalReturn{}, invalid("to: not on the origin of a redirect URI registered for the requester's app")
	}
	return ApprovalReturn{URL: u.String(), Origin: origin, App: core.AppID(app.ID), AppName: app.Name}, nil
}

// ReturnToApp checks to for the add-account link (27 The add-account link) against an app p consented to, by the
// same rule as ReturnTo. An app the user has no consent to is not_found, whatever the URL.
func (r *Registry) ReturnToApp(ctx context.Context, p core.Principal, app core.AppID, to string) (ApprovalReturn, error) {
	user, err := ownUser(p)
	if err != nil {
		return ApprovalReturn{}, err
	}
	if _, err := r.ConsentOf(ctx, p.Workspace, user, app); err != nil {
		return ApprovalReturn{}, err
	}
	u, origin, ok := returnOrigin(to)
	if !ok {
		return ApprovalReturn{}, invalid("to: an absolute https URL without userinfo or fragment")
	}
	var a row
	if err := r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		a, err = get(ctx, q, p.Workspace, app, lockNone)
		return err
	}); err != nil {
		return ApprovalReturn{}, err
	}
	if !registeredOrigin(a.App.RedirectUris, origin) {
		return ApprovalReturn{}, invalid("to: not on the origin of a redirect URI registered for the app")
	}
	return ApprovalReturn{URL: u.String(), Origin: origin, App: app, AppName: a.App.Name}, nil
}

// registeredOrigin reports whether origin is that of one of an app's redirect URIs.
func registeredOrigin(redirects []string, origin string) bool {
	return slices.ContainsFunc(redirects, func(ru string) bool {
		_, o, ok := returnOrigin(ru)
		return ok && o == origin
	})
}

// returnOrigin parses an absolute https URL of printable ASCII without userinfo or fragment and returns it with
// its origin: "https://" + the lower-cased host + ":port" unless the port is empty or 443. The URL returned is
// normalised the same way (lower-cased host, no default port), so it starts with its origin.
func returnOrigin(s string) (*url.URL, string, bool) {
	if s == "" || len(s) > maxReturnLen || strings.ContainsAny(s, "#\\") {
		return nil, "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f { // ASCII only, as registered redirect URIs are (an IDN host is in punycode)
			return nil, "", false
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" ||
		u.Fragment != "" || u.RawFragment != "" {
		return nil, "", false
	}
	host := strings.ToLower(u.Hostname())
	for i := 0; i < len(host); i++ { // a DNS name (an IDN in punycode) or an IP address, after Go's host unescaping
		if !hostByte(host[i]) {
			return nil, "", false
		}
	}
	port := u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	origin := "https://" + host
	u.Host = host
	if port != "" && port != "443" {
		origin += ":" + port
		u.Host += ":" + port
	}
	return u, origin, true
}

// hostByte reports whether c may appear in a lower-cased DNS name or IP address.
func hostByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == ':'
}
