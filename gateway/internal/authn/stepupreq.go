package authn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant/jcs"
)

// Limits on a step-up request's shape. The body is bounded by jcs.MaxInput.
const (
	maxRouteLen   = 200
	maxParams     = 32
	maxParamLen   = 200
	maxFieldShown = 80 // runes of one value in a summary
)

// stepUpRoute is the x-kelso-step-up metadata of one operation: the summary template ({name} is a path
// parameter) and the body fields worth showing the user.
type stepUpRoute struct {
	Summary string   `yaml:"summary"`
	Fields  []string `yaml:"fields"`
	// Numbered names the fields that list positions from 0. A person reads those lists numbered from 1, so the details show
	// that number too: without it the numbers to confirm wouldn't be the ones the person chose.
	Numbered []string `yaml:"numbered"`
	// Opaque names the top-level body properties that carry protocol values (a digest, a challenge, a sealed blob):
	// the statement names them rather than spelling them out (opaqueShown); the hash binds them whole. Unlike a
	// write-only value they aren't secret: the request as sent carries them.
	Opaque     []string `yaml:"opaque"`
	pathParams []string
}

var routeParam = regexp.MustCompile(`\{([a-z_]+)\}`)

// stepUpRoutes reads the x-kelso-step-up metadata of every operation in the embedded OpenAPI document, keyed by
// "METHOD route". It fails if the document is malformed, a template names a parameter the route doesn't have or a
// field names a write-only property.
var stepUpRoutes = sync.OnceValues(func() (map[string]stepUpRoute, error) { return parseStepUpRoutes(openapi.Spec) })

func parseStepUpRoutes(spec []byte) (map[string]stepUpRoute, error) {
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		return nil, fmt.Errorf("authn: openapi: %w", err)
	}
	writeOnly, err := openapi.WriteOnlyPaths(spec)
	if err != nil {
		return nil, fmt.Errorf("authn: %w", err)
	}
	props, err := openapi.BodyProperties(spec)
	if err != nil {
		return nil, fmt.Errorf("authn: %w", err)
	}
	out := map[string]stepUpRoute{}
	for route, ops := range doc.Paths {
		var params []string
		for _, m := range routeParam.FindAllStringSubmatch(route, -1) {
			params = append(params, m[1])
		}
		for method, node := range ops {
			var op struct {
				StepUp *stepUpRoute `yaml:"x-kelso-step-up"`
			}
			if method == "parameters" || node.Decode(&op) != nil || op.StepUp == nil {
				continue
			}
			r := *op.StepUp
			r.pathParams = params
			for _, m := range routeParam.FindAllStringSubmatch(r.Summary, -1) {
				if !slices.Contains(params, m[1]) {
					return nil, fmt.Errorf("authn: openapi: %s %s: x-kelso-step-up names {%s}", method, route, m[1])
				}
			}
			if r.Summary == "" {
				return nil, fmt.Errorf("authn: openapi: %s %s: x-kelso-step-up without a summary", method, route)
			}
			// A summary is stored and logged: it never shows a write-only value of its route, a field inside one, nor
			// an object that holds one.
			key := strings.ToUpper(method) + " " + route
			for _, f := range r.Fields {
				for _, p := range writeOnly[key] {
					if overlaps(strings.Split(f, "."), p) {
						return nil, fmt.Errorf("authn: openapi: %s: x-kelso-step-up shows the write-only field %s", key, f)
					}
				}
			}
			for _, n := range r.Numbered {
				if !slices.Contains(r.Fields, n) {
					return nil, fmt.Errorf("authn: openapi: %s: x-kelso-step-up numbered %s isn't a summary field", key, n)
				}
			}
			// An opaque value is one the route takes, and isn't shown in the summary.
			for _, o := range r.Opaque {
				if slices.Contains(r.Fields, o) || !slices.Contains(props[key].Names, o) {
					return nil, fmt.Errorf("authn: openapi: %s: x-kelso-step-up opaque %s is a summary field or not a property", key, o)
				}
			}
			out[key] = r
		}
	}
	return out, nil
}

// canonicalRequest checks req's shape and returns JCS({method, route, params, body, expected_version}), the bytes
// whose SHA-256 is the request hash (api/testvectors/stepup.json) and that a challenge stores; the body's write-only
// values are bound by their digest (bindWriteOnly). The body is parsed strictly (pkg/grant/jcs):
// duplicate names, invalid UTF-8, lone surrogates and inexact numbers are refused, never normalised.
func canonicalRequest(req core.StepUpRequest) ([]byte, error) {
	bad := func(what string) error { return kelso.New(problem.InvalidInput, "step-up request: "+what) }
	if req.Workspace == "" || len(req.Workspace) > maxParamLen || !utf8.ValidString(req.Workspace) {
		return nil, bad("workspace")
	}
	switch req.Method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return nil, bad("method")
	}
	if req.Route == "" || len(req.Route) > maxRouteLen || !utf8.ValidString(req.Route) {
		return nil, bad("route")
	}
	if len(req.Params) > maxParams {
		return nil, bad("params")
	}
	for k, v := range req.Params {
		if k == "" || len(k) > maxParamLen || len(v) > maxParamLen || !utf8.ValidString(k) || !utf8.ValidString(v) {
			return nil, bad("params")
		}
	}
	if req.ExpectedVersion != nil && (len(*req.ExpectedVersion) > maxParamLen || !utf8.ValidString(*req.ExpectedVersion)) {
		return nil, bad("expected_version")
	}
	body := json.RawMessage("null")
	if len(bytes.TrimSpace(req.Body)) > 0 {
		if err := jcs.Valid(req.Body); err != nil {
			return nil, bad("body")
		}
		paths, err := writeOnlyPaths()
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "openapi")
		}
		bound, err := bindWriteOnly(req.Body, paths[req.Method+" "+req.Route])
		if err != nil {
			return nil, bad("body")
		}
		body = bound
	}
	params := req.Params
	if params == nil {
		params = map[string]string{}
	}
	doc, err := json.Marshal(struct {
		Body            json.RawMessage   `json:"body"`
		ExpectedVersion *string           `json:"expected_version"`
		Method          string            `json:"method"`
		Params          map[string]string `json:"params"`
		Route           string            `json:"route"`
		Workspace       string            `json:"workspace"`
	}{body, req.ExpectedVersion, req.Method, params, req.Route, req.Workspace})
	if err != nil {
		return nil, bad("body")
	}
	out, err := jcs.Canonicalize(doc)
	if err != nil {
		return nil, bad("body")
	}
	return out, nil
}

// StepUpRequestHash is SHA-256(JCS({workspace, method, route, params, body, expected_version})) of req: what a step-up
// is bound to (05 Step-up, api/testvectors/stepup.json). The HTTP layer computes it from the request it received (route
// template, path and query parameters, the body bytes as sent, If-Match) and passes it to VerifyStepUp.
func StepUpRequestHash(req core.StepUpRequest) ([32]byte, error) {
	b, err := canonicalRequest(req)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// describe writes the summary of req that the user is shown and that is logged: the route's x-kelso-step-up
// template with its path parameters filled in, then the listed body fields that are present. Every value is quoted
// with control, format (bidi, zero-width) and other non-graphic characters escaped, so the request can't spoof it.
// Nothing a field carries is cut silently: a list (scopes, grants, redirect URIs, connections, rules) is counted in the
// summary and returned in lines, one item each, whole; a scalar or object too long for the summary is cut there and
// returned whole in lines too, as is every field when the summary as a whole is cut. The lines are shown and signed
// with the summary (withDetails), and the request hash covers the full values either way.
func describe(req core.StepUpRequest) (string, []string, error) {
	routes, err := stepUpRoutes()
	if err != nil {
		return "", nil, internal("step-up routes", err)
	}
	r, ok := routes[req.Method+" "+req.Route]
	if !ok {
		return "", nil, kelso.New(problem.InvalidInput, "this request doesn't take a step-up")
	}
	for _, name := range r.pathParams {
		if req.Params[name] == "" {
			return "", nil, kelso.New(problem.InvalidInput, "step-up request: path parameter "+name)
		}
	}
	summary := routeParam.ReplaceAllStringFunc(r.Summary, func(m string) string {
		return show(req.Params[m[1:len(m)-1]])
	})
	var lines, whole []string
	var fields map[string]json.RawMessage
	parsed := len(req.Body) > 0 && json.Unmarshal(req.Body, &fields) == nil
	if len(r.Fields) > 0 && parsed {
		var shown []string
		for _, f := range r.Fields {
			v, ok := field(fields, f)
			if !ok {
				continue
			}
			var items []json.RawMessage
			if json.Unmarshal(v, &items) == nil {
				if len(items) == 0 {
					shown = append(shown, f+": none")
					continue
				}
				shown = append(shown, f+": "+strconv.Itoa(len(items))+", listed below")
				for _, it := range items {
					s := plainJSON(it)
					var pos int
					if slices.Contains(r.Numbered, f) && json.Unmarshal(it, &pos) == nil {
						s = fmt.Sprintf("number %d (%s in the request, which counts from 0)", pos+1, s)
					}
					lines = append(lines, f+": "+s)
				}
				continue
			}
			s := showJSON(v)
			shown = append(shown, f+": "+s)
			full := f + ", in full: " + plainJSON(v)
			if strings.HasSuffix(s, "…") || strings.HasSuffix(s, `…"`) {
				lines = append(lines, full)
			} else {
				whole = append(whole, full)
			}
		}
		if len(shown) > 0 {
			summary += " (" + strings.Join(shown, ", ") + ")"
		}
	}
	if parsed {
		// Every other property the body gives is shown too: what the summary doesn't name is still applied, so the
		// person sees it, whole.
		paths, err := writeOnlyPaths()
		if err != nil {
			return "", nil, internal("openapi", err)
		}
		lines = append(lines, rest(fields, nil, r.Fields, r.Opaque, paths[req.Method+" "+req.Route])...)
	}
	if req.ExpectedVersion != nil {
		summary += ", if still at version " + showETag(*req.ExpectedVersion)
	}
	if utf8.RuneCountInString(summary) > maxSummaryLen {
		// The summary is cut: every field it held is shown whole below.
		lines = append(lines, whole...)
	}
	return clip(summary, maxSummaryLen), lines, nil
}

// secretShown stands in a details line for a write-only value: it is bound by its digest, never shown.
const secretShown = "a secret, set and not shown"

// opaqueShown stands in a details line for a route's opaque value (a protocol digest, challenge or sealed blob):
// named and bound by the request hash, its value left to the request itself. It isn't hidden: the hand-off page shows
// the request as sent, this value with it, so the line says what it is rather than that it isn't shown.
const opaqueShown = "a protocol value, not a secret: bound as the request sends it"

// opaqueLine is the line of the opaque value name: in words of its own for the two of a stored token, which a newcomer meets
// first. Each still names its value and that the touch binds it.
func opaqueLine(name string) string {
	switch name {
	case "sealed":
		return name + ": the credential, encrypted so that only the broker reads it; bound as the request sends it"
	case "number":
		return name + ": a random number from the broker, so that this sealed credential can be stored only once; bound as the request sends it"
	}
	return name + ": " + opaqueShown
}

// rest is a details line for each value of obj (at path prefix) that the route's summary fields don't show, in key
// order: a list item by item, anything else whole. An object some of whose members are summary fields
// ("limits.watches") is gone into, so only its other members are added; a write-only value, and a top-level one the
// route names opaque, is named, its value left to the request (opaqueLine).
func rest(obj map[string]json.RawMessage, prefix, shown, opaque []string, writeOnly [][]string) []string {
	var lines []string
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		path := append(slices.Clone(prefix), k)
		name := strings.Join(path, ".")
		if slices.Contains(shown, name) {
			continue
		}
		v := obj[k]
		if slices.ContainsFunc(writeOnly, func(p []string) bool { return slices.Equal(p, path) }) {
			lines = append(lines, name+": "+secretShown)
			continue
		}
		if len(prefix) == 0 && slices.Contains(opaque, k) {
			lines = append(lines, opaqueLine(name))
			continue
		}
		if slices.ContainsFunc(shown, func(f string) bool { return strings.HasPrefix(f, name+".") }) {
			var inner map[string]json.RawMessage
			if json.Unmarshal(v, &inner) == nil && inner != nil {
				lines = append(lines, rest(inner, path, shown, opaque, writeOnly)...)
				continue
			}
		}
		var items []json.RawMessage
		if json.Unmarshal(v, &items) == nil && len(items) > 0 {
			for _, it := range items {
				lines = append(lines, name+": "+plainJSON(it))
			}
			continue
		}
		lines = append(lines, name+": "+plainJSON(v))
	}
	return lines
}

// BodyLines is a details line for every value of a request body to method and route, as a step-up over it shows
// the values its summary doesn't name: a list item by item, anything else whole, a write-only value named and not
// shown. A change set's touch lists each item's body so.
func BodyLines(method, route string, body json.RawMessage) ([]string, error) {
	var fields map[string]json.RawMessage
	if len(bytes.TrimSpace(body)) == 0 || json.Unmarshal(body, &fields) != nil {
		return nil, nil
	}
	paths, err := writeOnlyPaths()
	if err != nil {
		return nil, internal("openapi", err)
	}
	routes, err := stepUpRoutes()
	if err != nil {
		return nil, internal("step-up routes", err)
	}
	return rest(fields, nil, nil, routes[method+" "+route].Opaque, paths[method+" "+route]), nil
}

// plainJSON is a value as a details line shows it: a string as it is (withDetails escapes it), anything else as its
// canonical form, whole.
func plainJSON(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	c, err := jcs.Canonicalize(v)
	if err != nil {
		return "?"
	}
	return string(c)
}

// withDetails adds lines to a summary, one per line, each escaped as a summary's values are (control, format and
// other non-graphic characters) but never cut: what the person signs is shown whole. Details too long to show are
// refused.
func withDetails(summary string, lines []string) (string, error) {
	var b strings.Builder
	b.WriteString(summary)
	for _, l := range lines {
		q := strconv.QuoteToGraphic(l)
		b.WriteString("\n")
		b.WriteString(strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`))
	}
	if n := b.Len() - len(summary); n > maxDetailsLen {
		// Not "make it in smaller steps": a whole-document request (the permission settings, a policy) has none.
		return "", kelso.New(problem.InvalidInput, fmt.Sprintf("the details of this change come to %d KiB, more than the "+
			"%d KiB a step-up shows; a step-up never cuts what it shows, so it can't be offered for this request",
			(n+1023)>>10, maxDetailsLen>>10))
	}
	return b.String(), nil
}

// field is the body field named by f: a top-level name, or a dotted path into nested objects ("limits.watches"), so a
// route lists each value of an object on its own, shown whole rather than cut with the object.
func field(fields map[string]json.RawMessage, f string) (json.RawMessage, bool) {
	name, rest, nested := strings.Cut(f, ".")
	v, ok := fields[name]
	if !ok || !nested {
		return v, ok
	}
	var inner map[string]json.RawMessage
	if json.Unmarshal(v, &inner) != nil {
		return nil, false
	}
	return field(inner, rest)
}

// plainETag is an entity tag of plain characters, already quoted as an HTTP header writes it.
var plainETag = regexp.MustCompile(`^(W/)?"[A-Za-z0-9._:+/=-]{1,128}"$`)

// showETag shows an If-Match value: a plain entity tag as it is (it is quoted already; quoting it again showed
// backslashes), anything else quoted as by show.
func showETag(v string) string {
	if plainETag.MatchString(v) {
		return v
	}
	return show(v)
}

// show quotes s for a summary, escaping everything that isn't a graphic character.
func show(s string) string { return strconv.QuoteToGraphic(clip(s, maxFieldShown)) }

// showJSON shows a JSON value: strings quoted as by show, other scalars as written, objects and arrays as their
// canonical form, clipped.
func showJSON(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return show(s)
	}
	c, err := jcs.Canonicalize(v)
	if err != nil {
		return "?"
	}
	q := strconv.QuoteToGraphic(clip(string(c), maxFieldShown))
	return q[1 : len(q)-1]
}

// clip cuts s to at most n runes, marking the cut.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// bodyProperties are the top-level property names of each operation's request body (openapi.BodyProperties).
var bodyProperties = sync.OnceValues(func() (map[string]openapi.BodyShape, error) {
	props, err := openapi.BodyProperties(openapi.Spec)
	if err != nil {
		return nil, fmt.Errorf("authn: %w", err)
	}
	return props, nil
})

// exactBody refuses a step-up body whose top level holds a key its route's request body doesn't name, byte for byte:
// the statement reads keys exactly, and encoding/json would decode a case- or Unicode-folded spelling ("Scopes",
// "ſcopes") into the property, so the person would sign one value and another would apply. The HTTP layer's decoder
// refuses folded keys at every depth (httpapi jsoncodec); this keeps a step-up from even being offered over one, and
// refuses keys the route doesn't take, which nothing would show. StepUpBind checks it; a step-up is then usable only
// with the same request (its hash), so verifying needs no second check.
func exactBody(req core.StepUpRequest) error {
	props, err := bodyProperties()
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "openapi")
	}
	shape, ok := props[req.Method+" "+req.Route]
	if !ok || shape.Open {
		return nil
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(req.Body, &top) != nil {
		return nil // not an object: the route's decoder refuses it
	}
	for k := range top {
		if !slices.Contains(shape.Names, k) {
			return kelso.New(problem.InvalidInput, "step-up request: body: "+strconv.QuoteToGraphic(k)+
				" is not a property of this request (spelled exactly)")
		}
	}
	return nil
}

// ExactBody is exactBody for a request the gateway reads outside a step-up: an item of a proposed change set, whose
// diff is read by key as a step-up's statement is.
func ExactBody(method, route string, body json.RawMessage) error {
	return exactBody(core.StepUpRequest{Method: method, Route: route, Body: body})
}

// writeOnlyPaths are the write-only paths of each operation's request body (openapi.WriteOnlyPaths).
var writeOnlyPaths = sync.OnceValues(func() (map[string][][]string, error) {
	paths, err := openapi.WriteOnlyPaths(openapi.Spec)
	if err != nil {
		return nil, fmt.Errorf("authn: %w", err)
	}
	return paths, nil
})

// overlaps reports whether field f (a dotted path in a summary) is a write-only path p, lies inside it or holds it;
// p's array segment (openapi.Item) stands for any one segment, and a field does not index arrays.
func overlaps(f, p []string) bool {
	q := slices.DeleteFunc(slices.Clone(p), func(s string) bool { return s == openapi.Item })
	n := min(len(f), len(q))
	return slices.Equal(f[:n], q[:n])
}

// digestPrefix starts the value that stands for a write-only one in the bound form of a step-up request.
const digestPrefix = "sha256:"

// bindWriteOnly returns body with the value at each of the route's write-only paths replaced by
// "sha256:" + base64url(SHA-256(JCS(value))): canonical when it replaced any, else body as given
// (docs/design/36-contracts.md, Step-up request hash). A value elsewhere, a key of the same name in a
// free-form object included, is kept. The
// request hash is over this form, and the challenge stores it: a secret sent with a step-up (a provider's
// client_secret) never rests in a challenge row, and a repeat with another secret has another hash. The digest is
// only as strong as the secret is unguessable; a provider's client secret is high-entropy.
func bindWriteOnly(body []byte, paths [][]string) ([]byte, error) {
	if len(paths) == 0 {
		return body, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	changed := false
	for _, p := range paths {
		c, err := digestAt(v, p)
		if err != nil {
			return nil, err
		}
		changed = changed || c
	}
	if !changed {
		return body, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(raw)
}

// digestAt replaces the value at path p in v (an object member, or with openapi.Item every array item) by its digest,
// in place, and reports whether there was one.
func digestAt(v any, p []string) (bool, error) {
	if len(p) == 0 {
		return false, nil
	}
	switch t := v.(type) {
	case map[string]any:
		x, ok := t[p[0]]
		if !ok || p[0] == openapi.Item {
			return false, nil
		}
		if len(p) > 1 {
			return digestAt(x, p[1:])
		}
		d, err := digestOf(x)
		t[p[0]] = d
		return err == nil, err
	case []any:
		if p[0] != openapi.Item {
			return false, nil
		}
		changed := false
		for i, x := range t {
			if len(p) > 1 {
				c, err := digestAt(x, p[1:])
				if err != nil {
					return false, err
				}
				changed = changed || c
				continue
			}
			d, err := digestOf(x)
			if err != nil {
				return false, err
			}
			t[i], changed = d, true
		}
		return changed, nil
	}
	return false, nil
}

// digestOf is "sha256:" + base64url(SHA-256(JCS(x))).
func digestOf(x any) (string, error) {
	raw, err := json.Marshal(x)
	if err != nil {
		return "", err
	}
	c, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return digestPrefix + base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
