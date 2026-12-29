package manifest

// File routes (docs/design/25-files.md#the-manifest-file-hosts-and-download-routes): multi-segment
// placeholders and routes on file hosts.
//
// A "{name+}" placeholder takes one or more path segments. It is allowed only as the last segment of a file: true
// route's template (Telegram's "/{file_path+}", Linear's "/{org}/{file}/{name+}"), so a crafted value can never
// reach another route of the API ("/bot<token>/<method>"), or of an upload: true route (uploadMultiOK): on the fence
// after at least two segments (GitHub's "/repos/{owner}/{name}/contents/{path+}"), or on a file host with a signed
// path the service handed out (Linear's storage URL). An upload route runs only as the upload step of its op, never
// for a raw request, and the value stays below the route's own prefix. Each segment it takes must be non-empty, not "." or
// "..", and hold no "%2F", "%2E", "%5C" or backslash (CheckMultiSegment); the request path must also pass
// netguard.CheckPath, which refuses any other non-canonical escape. The gateway checks a value before it builds a
// request and the broker checks the path again at step 8 (route_mismatch).
//
// A route with host is matched on that file host, under its path prefix, instead of under the slot's fence
// (Bound.MatchFileOp); Bound.MatchOp never matches such a route.

import (
	"errors"
	"fmt"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// ErrMultiSegment is wrapped by CheckMultiSegment refusals.
var ErrMultiSegment = errors.New("manifest: multi-segment value refused")

// multiName returns the name of a "{name+}" placeholder segment.
func multiName(seg string) (string, bool) {
	inner, ok := strings.CutPrefix(seg, "{")
	if !ok {
		return "", false
	}
	inner, ok = strings.CutSuffix(inner, "+}")
	return inner, ok
}

// CheckMultiSegment checks an escaped value of a "{name+}" placeholder: one or more "/"-separated segments, none
// empty, "." or "..", none holding a backslash or the escapes %2F, %2E or %5C in either case. The whole value must
// also be a valid path tail (netguard.CheckPath of "/"+value), so other non-canonical escapes are refused there.
func CheckMultiSegment(v string) error {
	if v == "" {
		return fmt.Errorf("%w: empty", ErrMultiSegment)
	}
	for seg := range strings.SplitSeq(v, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: empty or dot segment", ErrMultiSegment)
		}
		u := strings.ToUpper(seg)
		if strings.Contains(seg, `\`) || strings.Contains(u, "%2F") || strings.Contains(u, "%2E") || strings.Contains(u, "%5C") {
			return fmt.Errorf("%w: encoded separator or dot", ErrMultiSegment)
		}
	}
	if err := netguard.CheckPath("/" + v); err != nil {
		return fmt.Errorf("%w: %w", ErrMultiSegment, err)
	}
	return nil
}

// Multi reports whether the template ends in a "{name+}" placeholder.
func (p PathTemplate) Multi() bool { return p.multi }

// Params returns the template's placeholder names in order.
func (p PathTemplate) Params() []string {
	var out []string
	for _, n := range p.names {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// matchMulti matches path against a template whose last segment is "{name+}": the literal and single
// placeholders as Match does, then one or more segments for the last placeholder.
func (p PathTemplate) matchMulti(path string, fold bool) (map[string]string, bool) {
	if !strings.HasPrefix(path, "/") {
		return nil, false
	}
	parts := strings.Split(path[1:], "/")
	n := len(p.segs)
	if len(parts) < n {
		return nil, false
	}
	params := make(map[string]string, p.params)
	for i := 0; i < n-1; i++ {
		seg := parts[i]
		if p.names[i] != "" {
			if seg == "" {
				return nil, false
			}
			params[p.names[i]] = seg
			continue
		}
		if seg != p.segs[i] && (!fold || !strings.EqualFold(seg, p.segs[i])) {
			return nil, false
		}
	}
	rest := strings.Join(parts[n-1:], "/")
	if CheckMultiSegment(rest) != nil {
		return nil, false
	}
	params[p.names[n-1]] = rest
	return params, true
}

// uploadMultiOK reports whether an upload route may end in "{name+}": on the fence after at least two segments
// (slashes counts the template's "/"), or on a file host with query: signed (the path is the service's signed URL,
// kit.SignedPath).
func uploadMultiOK(rt Route, slashes int) bool {
	if rt.Host != "" {
		return rt.Query == QuerySigned
	}
	return slashes >= 3
}

// checkRouteFile refuses, when a router is built, what lint refuses for file routes, so a manifest that skipped
// lint can't widen a route: "{name+}", host and query on a route that is not file: true, and a query other than
// "signed".
func checkRouteFile(rt Route, tpl PathTemplate) error {
	switch {
	case rt.File && rt.Upload:
		return fmt.Errorf("%w: %q: a route is a file route or an upload route", ErrInvalidRoutes, rt.Path)
	case rt.Upload && tpl.multi && !uploadMultiOK(rt, strings.Count(rt.Path, "/")):
		return fmt.Errorf("%w: %q: {name+} on an upload route only on the fence after two segments, or with a signed path on a file host", ErrInvalidRoutes, rt.Path)
	case rt.Upload && rt.Method != "POST" && rt.Method != "PUT":
		return fmt.Errorf("%w: %q: an upload route is a POST or a PUT", ErrInvalidRoutes, rt.Path)
	case rt.File, rt.Upload:
	case tpl.multi:
		return fmt.Errorf("%w: %q: {name+} only on file routes", ErrInvalidRoutes, rt.Path)
	case rt.Host != "" || rt.Query != "":
		return fmt.Errorf("%w: %q: host and query only on file routes", ErrInvalidRoutes, rt.Path)
	}
	if rt.Query != "" && rt.Query != QuerySigned {
		return fmt.Errorf("%w: %q: unknown query mode", ErrInvalidRoutes, rt.Path)
	}
	if rt.File && rt.Method != "GET" {
		return fmt.Errorf("%w: %q: a file route is a GET", ErrInvalidRoutes, rt.Path)
	}
	return nil
}

// filesPathCollides reports whether files.path.prefix equals the prefix of a path auth variant: the download path
// "/<prefix><secret>/{name+}" would then be the API's own "/<prefix><secret>/<method>", and a crafted value would
// reach any API method under a download grant. A different prefix makes the first segment differ, since the secret
// is the same.
func filesPathCollides(m Manifest) bool {
	if m.Files == nil || m.Files.Path == nil {
		return false
	}
	for _, v := range m.Auth.Variants {
		if v.Kind == AuthPath && v.Path != nil && v.Path.Prefix == m.Files.Path.Prefix {
			return true
		}
	}
	return false
}

// checkFilesPath refuses, when a router is built, a files.path that collides with the API's path credential
// (filesPathCollides; lint's files_path).
func checkFilesPath(m Manifest) error {
	if filesPathCollides(m) {
		return fmt.Errorf("%w: files.path.prefix is the API's path-credential prefix", ErrInvalidRoutes)
	}
	return nil
}

// ErrNotFileHost is returned when a URL lies on no file host of the op's file route.
var ErrNotFileHost = errors.New("manifest: url not on the file route's host")

// FileHostEntry returns a declared file host resolved with the bound config (ResolveFileHost).
func (b *Bound) FileHostEntry(id string) (brokerlocal.FenceEntry, FileHost, error) {
	return ResolveFileHost(b.r.m, b.config, id)
}

// FileHostEntries returns every declared file host resolved with the bound config, for redirect placement (25
// Following redirects, step 4). A host that doesn't resolve is an error: the broker refuses the connection rather
// than drop a host silently.
func (b *Bound) FileHostEntries() ([]brokerlocal.FenceEntry, []FileHost, error) {
	if b.r.m.Files == nil {
		return nil, nil, nil
	}
	es := make([]brokerlocal.FenceEntry, 0, len(b.r.m.Files.Hosts))
	hs := make([]FileHost, 0, len(b.r.m.Files.Hosts))
	for _, h := range b.r.m.Files.Hosts {
		e, fh, err := b.FileHostEntry(h.ID)
		if err != nil {
			return nil, nil, err
		}
		es, hs = append(es, e), append(hs, fh)
	}
	return es, hs, nil
}

// MatchFileOp is step 8 for the first hop of a file step whose route names a host: the URL's scheme, host and
// port must be that file host's, and its path, relative to the host's path prefix, must match the route's
// template. The match's Slot is the route's slot; the returned host says whether the credential goes there
// (FileHost.Inject). A route without host is matched by MatchOp instead.
func (b *Bound) MatchFileOp(ref, method string, t netguard.Target) (RouteMatch, FileHost, error) {
	op, ok := b.r.Op(ref)
	if !ok {
		if _, _, err := ParseOpRef(ref); err != nil {
			return RouteMatch{}, FileHost{}, err
		}
		return RouteMatch{}, FileHost{}, fmt.Errorf("%w: %s", ErrUnknownOp, ref)
	}
	rt, ok := FileRoute(op)
	if up, isUp := UploadRoute(op); isUp { // an upload op's upload route on a file host
		rt, ok = up, true
	} else if !IsDownload(op) {
		ok = false
	}
	if !ok || rt.Host == "" {
		return RouteMatch{}, FileHost{}, fmt.Errorf("%w: %s has no file route on a file host", ErrNoRoute, ref)
	}
	if method != rt.Method {
		return RouteMatch{}, FileHost{}, ErrBadMethod
	}
	e, h, err := b.FileHostEntry(rt.Host)
	if err != nil {
		return RouteMatch{}, FileHost{}, err
	}
	if err := netguard.CheckPath(t.Path); err != nil {
		return RouteMatch{}, FileHost{}, fmt.Errorf("%w: %w", ErrBadPath, err)
	}
	if !strings.HasSuffix(e.PathPrefix, "/") {
		return RouteMatch{}, FileHost{}, fmt.Errorf("%w: file host prefix is not a directory", ErrNotFileHost)
	}
	rel, ok := relative(e, t)
	if !ok {
		return RouteMatch{}, FileHost{}, ErrNotFileHost
	}
	tpl, err := ParsePathTemplate(rt.Path)
	if err != nil {
		return RouteMatch{}, FileHost{}, err
	}
	params, ok := tpl.Match(rel, false)
	if !ok {
		return RouteMatch{}, FileHost{}, fmt.Errorf("%w: %s", ErrNoRoute, ref)
	}
	return RouteMatch{Op: op, Route: rt, Slot: slotOf(rt), Params: params}, h, nil
}

// FileURL builds the first hop of a file route on its file host from a path relative to the host's prefix and a
// query (carried unchanged for query: signed routes). It is the gateway's counterpart of MatchFileOp.
func (b *Bound) FileURL(hostID, rel, rawQuery string) (netguard.Target, error) {
	e, _, err := b.FileHostEntry(hostID)
	if err != nil {
		return netguard.Target{}, err
	}
	if err := netguard.CheckPath(rel); err != nil {
		return netguard.Target{}, fmt.Errorf("%w: %w", ErrBadPath, err)
	}
	t := netguard.Target{Host: e.Host, Path: strings.TrimSuffix(e.PathPrefix, "/") + rel, RawQuery: rawQuery}
	if e.Port != nil {
		t.Port = *e.Port
	}
	return netguard.ParseURL(t.String())
}
