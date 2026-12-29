package outbound

// Following one redirect of a file step (docs/design/25-files.md#following-redirects, steps 1–5). Any failure
// after the first hop was sent is FAILED (a request already reached the service): redirect_limit for one hop too
// many, redirect_refused for everything else. The Location is leak-scanned before anything else uses it.

import (
	"net/url"
	"strings"

	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// maxLocation bounds a Location header the broker looks at.
const maxLocation = 8 << 10

// redirect checks the Location of hop number hop (answered from cur) and returns the next hop.
func (d *download) redirect(cur netguard.Target, loc string, hop int) (netguard.Target, error) {
	refuse := func(why string) (netguard.Target, error) {
		return netguard.Target{}, fail(grant.RefusalRedirectRefused, true, why)
	}
	if loc == "" || len(loc) > maxLocation {
		return refuse("redirect without a usable Location")
	}
	// 3. Scan, before anything else is decided and before the Location is parsed or used, so even a refused
	// redirect counts what it echoed (scrub).
	if n, ok := scanLocation(d.resp.Injected, loc); n > 0 || !ok {
		d.resp.Scrub += n
		return refuse("Location holds an injected secret or does not decode")
	}
	// A credential in the path is never carried to another URL (25 Following redirects, step 6).
	if d.cred != nil && d.v.Kind == manifest.AuthPath {
		return refuse("redirect after a path credential")
	}
	// 1. Count.
	if uint64(hop)+1 > d.c.Redirects { //nolint:gosec // G115: hop counts up from 0
		return netguard.Target{}, fail(grant.RefusalRedirectLimit, true, "more redirects than lim.redir")
	}
	// 2. Parse: resolved against the current URL, https, no userinfo.
	base, err := url.Parse(cur.SendURL())
	if err != nil {
		return refuse("current URL")
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return refuse("Location does not parse")
	}
	u := base.ResolveReference(ref)
	if !strings.EqualFold(u.Scheme, "https") {
		return refuse("Location is not https")
	}
	if u.User != nil || u.Host == "" || u.Opaque != "" {
		return refuse("Location has userinfo or no host")
	}
	u.Fragment, u.RawFragment = "", ""
	next, err := netguard.ParseURL(u.String())
	if err != nil {
		// A path spelled other than CheckPath's canonical way: a presigned storage URL (Jira attachments, GitHub
		// release assets) signed over its path bytes, or a service's own spelling of a file name (Confluence's
		// /wiki/download/attachments/{page}/report(v2)%2B1.pdf). Placed (step 4) by its canonical spelling like any
		// hop, so a fence entry is compared with the decoded segments, and sent byte-exact. The credential rule per
		// hop doesn't change (credentialHost). next is canonical (every check uses it); next.SendPath is only for the
		// request line.
		if next, err = netguard.ParseSignedURL(u.String()); err != nil {
			return refuse("Location is not a valid URL")
		}
	}
	// 4. Place. The refused target's host goes into the receipt too (the host alone is no secret).
	if !d.place.later(next) {
		d.resp.Hosts = append(d.resp.Hosts, receipts.Host(next))
		return refuse("Location outside the fence and the file hosts")
	}
	// 5. Method: a file step is a GET (checked by Download); 303 turns a HEAD into nothing else.
	return next, nil
}

// scanLocation counts the injected secrets in a Location: as it is (leakscan.Contains covers the raw, base64 and
// fully percent-encoded forms), and after each round of percent-decoding, so a Location that encodes only some of a
// secret's bytes, or encodes it twice, is found too. ok is false when the Location does not percent-decode.
func scanLocation(secrets [][]byte, loc string) (int, bool) {
	n := leakscan.Contains(secrets, []byte(loc))
	for range 3 {
		dec, err := url.PathUnescape(loc)
		if err != nil {
			return n, false
		}
		if q, err := url.QueryUnescape(loc); err == nil && q != dec { // '+' as a space
			n += leakscan.Contains(secrets, []byte(q))
		}
		if dec == loc {
			break
		}
		loc = dec
		n += leakscan.Contains(secrets, []byte(loc))
	}
	return n, true
}
