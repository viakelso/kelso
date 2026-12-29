package kit

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// Request building (09 Operation definition: "kit builds the request"). Op code calls
//
//	req := ctx.Request("POST", "/repos/{owner}/{repo}/issues/{number}/comments",
//		kit.Path(in.Owner, in.Repo, in.Number), kit.JSON(map[string]any{"body": in.Body}))
//
// and a Ctx implementation builds it with NewRequest. Options can't return errors, so an option that fails (a path
// value of an unsupported type, a body that doesn't marshal) marks the request invalid; Prepare refuses it.
//
// Every Ctx implementation must send only what Prepare returns: it never builds a URL from Request.PathParams or
// Request.Query itself, since only Prepare checks the route, escapes the values and refuses invalid requests. The
// absolute URL is BaseURL(manifest, config, slot) + Prepared.Path; the base is the slot's first prefix entry of the
// fence resolved with the connection's config, the rule manifest.Bound.URL builds URLs with, so both hash the same
// URL into the grant.

// invalidKey is the PathParams key under which an option records why the request is invalid. No placeholder can be
// named "".
const invalidKey = ""

// Default caps when the manifest sets no limits.
const (
	DefaultMaxRequestBytes  = 1 << 20
	DefaultMaxResponseBytes = 4 << 20
)

// MaxRequests bounds the requests one op run may send: the gateway's op runtime (and the conformance Ctx) refuses
// the request past it without sending it (ErrRequestCap for a read). Declared reads (kit.Read) count apart. It is a
// safety limit against op code that loops, not a budget to spend: an op that sends one request per item sizes its
// largest page from it, so the largest page it serves always fits.
const MaxRequests = 50

// RequestCap is the most requests one run of op may send when it carries files staged files: MaxRequests, or for
// an upload op the writes it declares for each file (manifest.UploadWrites) when they are more, so an upload of
// several files that sends one upload step per file (Slack) is bounded by its files, not cut part way.
func RequestCap(op manifest.Op, files int) int {
	return max(MaxRequests, manifest.UploadWrites(op)*files)
}

// NewRequest builds a request for a manifest route: method and path template as in the manifest, then the options
// in order. Ctx implementations return it from Ctx.Request.
func NewRequest(method, pathTemplate string, opts ...RequestOption) *Request {
	r := &Request{Method: strings.ToUpper(method), PathTemplate: pathTemplate, PathParams: map[string]string{}}
	for _, o := range opts {
		if o != nil {
			o(r)
		}
	}
	return r
}

func markInvalid(r *Request, reason string) {
	if r.PathParams == nil {
		r.PathParams = map[string]string{}
	}
	if _, already := r.PathParams[invalidKey]; !already {
		r.PathParams[invalidKey] = reason
	}
}

// Path fills the template's placeholders in order of appearance. Values are strings, integers or booleans; Prepare
// escapes them and refuses values that are not one plain path segment.
func Path(values ...any) RequestOption {
	return func(r *Request) {
		names := placeholders(r.PathTemplate)
		if len(names) != len(values) {
			markInvalid(r, "kit.Path: "+strconv.Itoa(len(values))+" values for "+strconv.Itoa(len(names))+" placeholders")
			return
		}
		for i, v := range values {
			s, ok := scalarString(v)
			if !ok {
				markInvalid(r, "kit.Path: unsupported value type for {"+names[i]+"}")
				return
			}
			setParam(r, names[i], s)
		}
	}
}

// PathParam fills one placeholder by name.
func PathParam(name string, value any) RequestOption {
	return func(r *Request) {
		s, ok := scalarString(value)
		if !ok || name == invalidKey {
			markInvalid(r, "kit.PathParam: unsupported value for {"+name+"}")
			return
		}
		setParam(r, name, s)
	}
}

func setParam(r *Request, name, value string) {
	if r.PathParams == nil {
		r.PathParams = map[string]string{}
	}
	r.PathParams[name] = value
}

// Query adds a query parameter. Values are strings, integers or booleans.
func Query(key string, value any) RequestOption {
	return func(r *Request) {
		s, ok := scalarString(value)
		if !ok {
			markInvalid(r, "kit.Query: unsupported value type for "+key)
			return
		}
		if r.Query == nil {
			r.Query = url.Values{}
		}
		r.Query.Add(key, s)
	}
}

// SignedQuery sets the request's query to raw, a service's signed query taken unchanged from the URL its metadata
// gave (without the "?"). Prepare accepts it only on a file route marked query: signed (manifest.QuerySigned) and
// never together with Query; it carries the bytes as they are, since re-encoding would break the signature. The
// query is a credential: op code must not return, log or wrap it in an error.
func SignedQuery(raw string) RequestOption {
	return func(r *Request) { r.RawQuery = raw }
}

// SignedPath sets the request's path to escaped, a signed URL's path relative to the file host's prefix exactly as
// the service spelled it (url.URL.EscapedPath, prefix removed). Prepare accepts it only on a file route marked
// query: signed, never with path parameters, and only when the broker would accept it (netguard.ParseSignedURL: any
// valid percent-encoding whose decoded segments pass CheckPath's rules) and its canonical spelling matches the
// route's template. It is never re-escaped: re-spelling it would break its signature.
func SignedPath(escaped string) RequestOption {
	return func(r *Request) { r.RawPath = escaped }
}

// QueryIf adds a query parameter unless value is its type's zero value ("", 0, false).
func QueryIf(key string, value any) RequestOption {
	return func(r *Request) {
		if value == nil || reflect.ValueOf(value).IsZero() {
			return
		}
		Query(key, value)(r)
	}
}

// QueryValues adds every value of v.
func QueryValues(v url.Values) RequestOption {
	return func(r *Request) {
		if r.Query == nil {
			r.Query = url.Values{}
		}
		for k, vs := range v {
			for _, x := range vs {
				r.Query.Add(k, x)
			}
		}
	}
}

// JSON sets a JSON body (Content-Type application/json).
func JSON(v any) RequestOption {
	return func(r *Request) {
		b, err := json.Marshal(v)
		if err != nil {
			markInvalid(r, "kit.JSON: body does not marshal")
			return
		}
		r.Body, r.ContentType = b, "application/json"
	}
}

// Form sets a form-encoded body (Content-Type application/x-www-form-urlencoded).
func Form(v url.Values) RequestOption {
	return func(r *Request) {
		r.Body, r.ContentType = []byte(v.Encode()), "application/x-www-form-urlencoded"
	}
}

// Body sets a raw body and its content type.
func Body(contentType string, b []byte) RequestOption {
	return func(r *Request) { r.Body, r.ContentType = b, contentType }
}

// Header sets a request header. Only headers on the manifest's request allow-list pass Prepare; auth, cookie and
// framing headers never do.
func Header(name, value string) RequestOption {
	return func(r *Request) {
		if r.Header == nil {
			r.Header = http.Header{}
		}
		r.Header.Set(name, value)
	}
}

// Slot selects the credential slot ("default" when unset).
func Slot(name string) RequestOption {
	return func(r *Request) { r.Slot = name }
}

func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		rv := reflect.ValueOf(x)
		if rv.CanInt() {
			return strconv.FormatInt(rv.Int(), 10), true
		}
		return strconv.FormatUint(rv.Uint(), 10), true
	}
	return "", false
}

// Placeholders returns the {name} (and {name+}) segments of a path template in order.
func Placeholders(tpl string) []string { return placeholders(tpl) }

// placeholders returns the {name} segments of a template in order.
func placeholders(tpl string) []string {
	var out []string
	for seg := range strings.SplitSeq(tpl, "/") {
		if name, ok := placeholder(seg); ok {
			out = append(out, name)
		} else if name, ok := multiPlaceholder(seg); ok { // "{name+}" (download.go)
			out = append(out, name)
		}
	}
	return out
}

func placeholder(seg string) (string, bool) {
	if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
		name := seg[1 : len(seg)-1]
		if validName(name) {
			return name, true
		}
	}
	return "", false
}

func validName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		letter := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		if !letter && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// Prepared is a request checked against its op's manifest entry, ready to be made absolute (URL), hashed into a
// grant and sent by the broker.
type Prepared struct {
	Method   string
	Slot     string         // "default" when the request named none
	Route    manifest.Route // the manifest route it matched
	Path     string         // the concrete, escaped path
	RawQuery string         // encoded, keys sorted; a query: signed route's signed query unchanged
	Header   http.Header    // allow-listed headers, plus Content-Type when there is a body
	Body     []byte
}

// URL joins the slot's base URL (BaseURL) with the path and query.
func (p *Prepared) URL(base string) string {
	u := strings.TrimSuffix(base, "/") + p.Path
	if p.RawQuery != "" {
		u += "?" + p.RawQuery
	}
	return u
}

// methods an op may use.
var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// reservedHeaders never pass, whatever the manifest allows: the broker owns auth and framing.
var reservedHeaders = map[string]bool{
	"Authorization": true, "Proxy-Authorization": true, "Cookie": true, "Set-Cookie": true, "Host": true,
	"Content-Length": true, "Transfer-Encoding": true, "Connection": true, "Te": true, "Trailer": true,
	"Upgrade": true, "Keep-Alive": true, "X-Api-Key": true, "Private-Token": true, "X-Http-Method-Override": true,
	"X-Http-Method": true, "X-Method-Override": true, "Content-Encoding": true, "Forwarded": true,
	"X-Forwarded-For": true, "X-Forwarded-Host": true, "X-Forwarded-Proto": true,
}

// methodOverrideParams are query parameters some frameworks read as the HTTP method (09 Tier 3 refuses _method).
// A typed op may carry service-supplied values into its query (a next-page link), so they are refused here too.
var methodOverrideParams = map[string]bool{"_method": true, "x-http-method-override": true, "x-http-method": true,
	"x-method-override": true}

// Prepare checks a request op code built against the op's manifest entry and makes it concrete:
//
//   - method, path template and slot must equal one of op.Routes (template identity: op code can't reach a path the
//     manifest doesn't list, and a read op can't send a write); no query parameter overrides the method (_method);
//   - a read op's route must be GET or HEAD, or a POST marked read_post;
//   - every placeholder has a value and every value is one plain path segment (PlainSegment), escaped with
//     url.PathEscape;
//   - headers are on hdr's request allow-list and never reserved (auth, cookies, framing, method overrides);
//   - a signed path (SignedPath) only on a file route marked query: signed, without path parameters, matching the
//     route's template in the broker's canonical spelling; it is carried unchanged;
//   - a signed query (SignedQuery) only on a file route marked query: signed, never with Query, at most
//     MaxSignedQuery bytes of URL query characters (RFC 3986, with well-formed escapes); it is carried unchanged;
//   - GET, HEAD and DELETE carry no body, except a DELETE on a route marked delete_body (manifest.BodyAllowed); a
//     body has a content type and fits the request cap (lim or DefaultMaxRequestBytes).
//
// A broken request built by op code is a *CallError with code internal (ErrRouteNotDeclared for an undeclared
// route); a path value that is not a plain segment comes from the input and is invalid_input.
func Prepare(op manifest.Op, hdr *manifest.Headers, lim *manifest.Limits, req *Request) (*Prepared, error) {
	if req == nil {
		return nil, &CallError{Code: problem.Internal, Reason: "nil request"}
	}
	if reason, bad := req.PathParams[invalidKey]; bad {
		return nil, &CallError{Code: problem.Internal, Reason: reason}
	}
	method := strings.ToUpper(req.Method)
	if !methods[method] {
		return nil, ErrRouteNotDeclared
	}
	slot := req.Slot
	if slot == "" {
		slot = "default"
	}
	var route *manifest.Route
	for i := range op.Routes {
		r := &op.Routes[i]
		rs := r.Slot
		if rs == "" {
			rs = "default"
		}
		if strings.EqualFold(r.Method, method) && r.Path == req.PathTemplate && rs == slot {
			route = r
			break
		}
	}
	if route == nil {
		return nil, ErrRouteNotDeclared
	}
	readSafe := method == "GET" || method == "HEAD" || method == "POST" && route.ReadPost
	if op.Kind != manifest.KindWrite && !readSafe {
		return nil, ErrRouteNotDeclared
	}
	var path string
	var err error
	if req.RawPath != "" {
		path, err = signedPath(*route, req)
	} else {
		path, err = fillPath(route.Path, req.PathParams)
	}
	if err != nil {
		return nil, err
	}
	for k := range req.Query {
		if methodOverrideParams[strings.ToLower(k)] {
			return nil, &CallError{Code: problem.Internal, Reason: "query parameter " + k + " overrides the method"}
		}
	}
	p := &Prepared{Method: method, Slot: slot, Route: *route, Path: path, RawQuery: req.Query.Encode(), Header: http.Header{}}
	if req.RawQuery != "" {
		if err := checkSignedQuery(*route, req); err != nil {
			return nil, err
		}
		p.RawQuery = req.RawQuery
	}
	allowed := map[string]bool{}
	if hdr != nil {
		for _, h := range hdr.Request {
			allowed[http.CanonicalHeaderKey(h)] = true
		}
	}
	for k, vs := range req.Header {
		ck := http.CanonicalHeaderKey(k)
		if reservedHeaders[ck] || strings.HasPrefix(ck, "Proxy-") || !allowed[ck] {
			return nil, &CallError{Code: problem.Internal, Reason: "header " + ck + " is not on the connector's allow-list"}
		}
		if ck == "Content-Type" {
			return nil, &CallError{Code: problem.Internal, Reason: "set Content-Type with the body option"}
		}
		for _, v := range vs {
			if strings.ContainsAny(v, "\r\n\x00") {
				return nil, &CallError{Code: problem.Internal, Reason: "header " + ck + " has a control character"}
			}
			p.Header.Add(ck, v)
		}
	}
	if len(req.Body) > 0 {
		if !manifest.BodyAllowed(*route) {
			return nil, &CallError{Code: problem.Internal, Reason: method + " request with a body"}
		}
		if req.ContentType == "" || strings.ContainsAny(req.ContentType, "\r\n\x00") {
			return nil, &CallError{Code: problem.Internal, Reason: "body without a valid content type"}
		}
		maxBytes := int64(DefaultMaxRequestBytes)
		if lim != nil && lim.MaxRequestBytes > 0 {
			maxBytes = lim.MaxRequestBytes
		}
		if int64(len(req.Body)) > maxBytes {
			return nil, invalidInput("request body is larger than the connector's limit")
		}
		p.Body = req.Body
		p.Header.Set("Content-Type", req.ContentType)
	}
	return p, nil
}

// MaxSignedQuery caps a signed query (SignedQuery): storage signatures with a session token run to a few KiB.
const MaxSignedQuery = 8 << 10

// checkSignedQuery checks a signed query against its route. Its reasons never quote the query: it is a credential.
func checkSignedQuery(route manifest.Route, req *Request) error {
	switch {
	case !signedRoute(route):
		return &CallError{Code: problem.Internal, Reason: "a signed query on a route not marked query: signed"}
	case len(req.Query) > 0:
		return &CallError{Code: problem.Internal, Reason: "a signed query together with query parameters"}
	case len(req.RawQuery) > MaxSignedQuery:
		return invalidInput("the file's signed query is longer than the limit")
	case !queryChars(req.RawQuery):
		return invalidInput("the file's signed query is not a valid URL query")
	}
	vs, err := url.ParseQuery(req.RawQuery)
	if err != nil {
		return invalidInput("the file's signed query is not a valid URL query")
	}
	for k := range vs {
		if methodOverrideParams[strings.ToLower(k)] {
			return invalidInput("the file's signed query overrides the method")
		}
	}
	return nil
}

// signedRoute reports whether route takes a signed path and query: a file route of a download, or an upload route
// on a file host whose upload URL the service handed out (Slack's upload_url).
func signedRoute(route manifest.Route) bool {
	return (route.File || route.Upload) && route.Query == manifest.QuerySigned
}

// signedPath checks a signed path (SignedPath) against its route and returns it unchanged. Its reasons never quote
// the path.
func signedPath(route manifest.Route, req *Request) (string, error) {
	if !signedRoute(route) {
		return "", &CallError{Code: problem.Internal, Reason: "a signed path on a route not marked query: signed"}
	}
	if len(req.PathParams) > 0 {
		return "", &CallError{Code: problem.Internal, Reason: "a signed path together with path parameters"}
	}
	canon, ok := canonicalSignedPath(req.RawPath)
	if !ok {
		return "", invalidInput("the file's signed path is not a presigned path the broker accepts")
	}
	tpl, err := manifest.ParsePathTemplate(route.Path)
	if err != nil {
		return "", &CallError{Code: problem.Internal, Reason: "route path does not parse"}
	}
	if _, ok := tpl.Match(canon, false); !ok {
		return "", invalidInput("the file's signed path is not on the file route")
	}
	return req.RawPath, nil
}

// signedPathHost is the placeholder origin canonicalSignedPath parses a signed path under: only the path matters.
const signedPathHost = "https://signed-path.invalid"

// canonicalSignedPath returns the canonical spelling (netguard.CheckPath's) of a signed path, and whether the
// broker accepts the path as given: it runs netguard.ParseSignedURL itself, so kit and broker agree byte for byte,
// and requires the path the broker would send to be exactly p (no query or anything else cut off).
func canonicalSignedPath(p string) (string, bool) {
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	t, err := netguard.ParseSignedURL(signedPathHost + p)
	if err != nil || t.RawQuery != "" {
		return "", false
	}
	sent := t.SendPath
	if sent == "" {
		sent = t.Path
	}
	if sent != p {
		return "", false
	}
	return t.Path, true
}

// queryChars reports whether q holds only URL query characters (RFC 3986 query: unreserved, sub-delims, ":", "@",
// "/", "?") and escapes of two hex digits.
func queryChars(q string) bool {
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9':
		case strings.IndexByte("-._~!$&'()*+,;=:@/?", c) >= 0:
		case c == '%' && i+2 < len(q) && isHexDigit(q[i+1]) && isHexDigit(q[i+2]):
			i += 2
		default:
			return false
		}
	}
	return true
}

// fillPath substitutes the template's placeholders. Every placeholder must be filled and every parameter used.
func fillPath(tpl string, params map[string]string) (string, error) {
	if !strings.HasPrefix(tpl, "/") {
		return "", &CallError{Code: problem.Internal, Reason: "route path is not absolute"}
	}
	segs := strings.Split(tpl, "/")
	used := map[string]bool{}
	for i, seg := range segs {
		if !strings.ContainsAny(seg, "{}") {
			continue
		}
		if v, ok, err := fillMulti(seg, params, used); ok || err != nil { // "{name+}" (download.go)
			segs[i] = v
			if err != nil {
				return "", err
			}
			continue
		}
		name, ok := placeholder(seg)
		if !ok {
			return "", &CallError{Code: problem.Internal, Reason: "route path has a placeholder that is not a whole segment"}
		}
		if used[name] {
			return "", &CallError{Code: problem.Internal, Reason: "route path repeats the placeholder {" + name + "}"}
		}
		v, ok := params[name]
		if !ok {
			return "", &CallError{Code: problem.Internal, Reason: "no value for {" + name + "}"}
		}
		if !PlainSegment(v) {
			return "", invalidInput("{" + name + "}: must be one plain path segment")
		}
		segs[i] = url.PathEscape(v)
		used[name] = true
	}
	if len(used) != len(params) {
		return "", &CallError{Code: problem.Internal, Reason: "path parameter without a placeholder"}
	}
	return strings.Join(segs, "/"), nil
}

// PlainSegment reports whether an (unescaped) value may fill one path placeholder. It mirrors the broker's path
// check (pkg/netguard CheckPath) on the value escaped with url.PathEscape: the value is valid UTF-8, at most 1024
// bytes, not empty, not "." or "..", and holds no "/", "\", ";", ASCII control character or "%" followed by two
// hex digits (an escape that survives one decoding). Names that merely start with a dot (".github", ".well-known")
// are plain segments. A value it accepts, escaped, always passes the broker, so the gateway never signs a request
// the broker refuses (FuzzPreparePath checks this against netguard.CheckPath).
func PlainSegment(v string) bool {
	if v == "" || v == "." || v == ".." || len(v) > 1024 || !utf8.ValidString(v) {
		return false
	}
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '/' || c == '\\' || c == ';' || c < 0x20 || c == 0x7f:
			return false
		case c == '%' && i+2 < len(v) && isHexDigit(v[i+1]) && isHexDigit(v[i+2]):
			return false
		}
	}
	return true
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// BaseURL returns the base URL that routes of a slot are relative to, without the trailing "/": the manifest's
// fence resolved with the connection's config (manifest.ResolveFence: {config.*} placeholders filled, the config
// checked against its declared fields and patterns), then the slot's first prefix entry (one ending in "/"). This
// is the base manifest.Bound.URL builds with, so the gateway and the broker hash the same URL. Exact entries (an
// OAuth token URL, OIDC userinfo) are not bases. slot "" is the default slot.
func BaseURL(m manifest.Manifest, config map[string]string, slot string) (string, error) {
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	fence, err := manifest.ResolveFence(m, config)
	if err != nil {
		return "", &CallError{Code: problem.Internal, Reason: "the connection config doesn't resolve the fence"}
	}
	for _, e := range fence[slot] {
		if !strings.HasSuffix(e.PathPrefix, "/") {
			continue
		}
		t := netguard.Target{Host: e.Host, Path: strings.TrimSuffix(e.PathPrefix, "/")}
		if e.Port != nil {
			t.Port = *e.Port
		}
		return t.String(), nil
	}
	return "", &CallError{Code: problem.Internal, Reason: "slot " + slot + " has no fence prefix to send to"}
}

// RouteBaseURL is BaseURL for a route that may name its base (manifest.Route.Base): the named prefix
// entry of the slot, resolved with the config, or the slot's first prefix entry when the route names none. It
// agrees with manifest.Bound.URLAt, so the gateway and the broker hash the same URL.
func RouteBaseURL(m manifest.Manifest, config map[string]string, slot, base string) (string, error) {
	if base == "" {
		return BaseURL(m, config, slot)
	}
	if _, err := manifest.ResolveFence(m, config); err != nil {
		return "", &CallError{Code: problem.Internal, Reason: "the connection config doesn't resolve the fence"}
	}
	e, err := manifest.ResolveBase(m, config, slot, base)
	if err != nil {
		return "", &CallError{Code: problem.Internal, Reason: "the route's base is not a fence prefix of its slot"}
	}
	t := netguard.Target{Host: e.Host, Path: strings.TrimSuffix(e.PathPrefix, "/")}
	if e.Port != nil {
		t.Port = *e.Port
	}
	return t.String(), nil
}

// BaseURL returns the base URL of the route the request matched (RouteBaseURL).
func (p *Prepared) BaseURL(m manifest.Manifest, config map[string]string) (string, error) {
	return RouteBaseURL(m, config, p.Slot, p.Route.Base)
}

// TargetBaseURL is the base URL the request goes to: its route's file host (manifest.ResolveFileHost; a download's
// file route or an upload route on a file host), else BaseURL.
func (p *Prepared) TargetBaseURL(m manifest.Manifest, config map[string]string) (string, error) {
	if p.Route.Host == "" {
		return p.BaseURL(m, config)
	}
	e, _, err := manifest.ResolveFileHost(m, config, p.Route.Host)
	if err != nil {
		return "", &CallError{Code: problem.Internal, Reason: "the route's file host does not resolve"}
	}
	t := netguard.Target{Host: e.Host, Path: strings.TrimSuffix(e.PathPrefix, "/")}
	if e.Port != nil {
		t.Port = *e.Port
	}
	return t.String(), nil
}
