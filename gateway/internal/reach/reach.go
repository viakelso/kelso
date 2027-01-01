// Package reach classifies raw requests to a connected service (31 Classify): a REST request by its method and path, a
// GraphQL request by its parsed document. The classification is the gateway's: the broker classifies the request again
// from the signed manifest and refuses a grant weaker than its own class (06 step 8).
//
// The order is 31's: an op route (or a pinned GraphQL query), then the manifest's patterns, then the owner's
// patterns for the service, then the protocol default, which leaves the request unknown. An owner pattern never
// makes a request weaker than the protocol default: a read pattern is skipped for a request the default makes a
// write, because the broker, which doesn't know the owner's patterns, would refuse the read grant.
package reach

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// Op ids of raw grants (broker ceiling.OpRawHTTP, ceiling.OpRawGraphQL).
const (
	OpHTTP    = "http.raw"
	OpGraphQL = "graphql.raw"
)

// HTTPRequest is a raw REST request as a caller sends it.
type HTTPRequest struct {
	Method      string
	Path        string // relative to the connector's raw base, unescaped segments as the caller wrote them
	Query       url.Values
	Header      http.Header // only names on the manifest's request header list
	Body        []byte
	ContentType string // required with a body
}

// GraphQLRequest is a raw GraphQL request.
type GraphQLRequest struct {
	Query         string
	OperationName string
	Variables     map[string]any
}

// Call is a classified raw request, ready for policy and for the broker.
type Call struct {
	Tier    core.Tier
	Op      core.OpRef // the class: op id and version of an op route, a pattern's id, or none (unknown)
	HTTP    *core.HTTPRef
	GraphQL *core.GraphQLRef
	// What goes to the broker: the method, the path relative to the raw base (or the GraphQL path), the encoded
	// query, the headers and the body.
	Method   string
	Path     string
	RawQuery string
	Header   http.Header
	Body     []byte
	// GrantKind is the kind the grant carries: the class's kind, except a GraphQL read the broker can't tell is
	// one (neither pinned nor manifest.QueryOnly), which it counts as a write (31 The broker classifies too).
	GrantKind string
	// GrantOp is the grant's op: OpHTTP or OpGraphQL.
	GrantOp string
	// Template names an HTTP request without its values: the matched route's path template or the pattern's path
	// glob; empty for an unknown request.
	Template string
}

// Refusals. Each is invalid_input for the caller.
var (
	ErrNoRaw = errors.New("the connector has no raw tier")
)

func invalid(format string, a ...any) error {
	return kelso.New(problem.InvalidInput, fmt.Sprintf(format, a...))
}

// HTTP classifies a raw REST request. owner holds the owner's patterns for the connection's service.
func HTTP(m *manifest.Manifest, rt *manifest.Router, owner []manifest.Pattern, req HTTPRequest) (Call, error) {
	method := strings.ToUpper(req.Method)
	if !slices.Contains(manifest.Methods, method) {
		return Call{}, invalid("method %q is not allowed", req.Method)
	}
	if len(req.Body) > 0 && (method == http.MethodGet || method == http.MethodHead) {
		return Call{}, invalid("a %s request carries no body", method)
	}
	if len(req.Body) > 0 && (req.ContentType == "" || strings.ContainsAny(req.ContentType, "\r\n\x00")) {
		return Call{}, invalid("a body needs a valid content type")
	}
	if lim := m.Limits; lim != nil && lim.MaxRequestBytes > 0 && int64(len(req.Body)) > lim.MaxRequestBytes {
		return Call{}, invalid("the body is larger than the connector's limit")
	}
	rawQuery := req.Query.Encode()
	if manifest.OverridesMethod(rawQuery, req.ContentType, req.Body) {
		return Call{}, invalid("a _method parameter is refused")
	}
	header, err := headers(m, req.Header)
	if err != nil {
		return Call{}, err
	}
	if len(req.Body) > 0 {
		header.Set("Content-Type", req.ContentType)
	}
	c, err := rt.Classify(method, req.Path)
	switch {
	case errors.Is(err, manifest.ErrRawDisabled):
		return Call{}, kelso.New(problem.InvalidInput, ErrNoRaw.Error())
	case errors.Is(err, manifest.ErrGraphQLPath):
		return Call{}, invalid("the GraphQL path takes GraphQL requests")
	case errors.Is(err, manifest.ErrTypedOnly):
		return Call{}, invalid("the request matches an op that runs only as a typed op: call %s", strings.Join(c.Ops, ", "))
	case errors.Is(err, manifest.ErrOutsideRaw):
		return Call{}, invalid("the path is outside the connector's raw prefixes")
	case err != nil:
		return Call{}, invalid("the path is refused")
	}
	if on := c.OnRoute(); on.Pinned() {
		return Call{}, invalid("the path takes pinned GraphQL documents: call %s", strings.Join(on.Ops, ", "))
	}
	near := c.Near
	if c.By == manifest.ByDefault {
		if p, ok := ownerPattern(owner, c.Kind, func(p manifest.Pattern) bool { return p.MatchHTTP(method, req.Path) }); ok {
			c = manifest.PatternClassOf(p)
		} else if c.Kind == manifest.KindRead {
			// As the router does for the manifest's patterns: a read by default that an owner's write pattern names
			// with another spelling (letter case, a trailing "/") is that write.
			for _, p := range owner {
				if p.As.Kind == manifest.KindWrite && p.MatchHTTPLoose(method, req.Path) {
					c = manifest.PatternClassOf(p)
					break
				}
			}
		}
	}
	op := opRef(m, c)
	if near != nil { // an owner's pattern doesn't take it away
		n := opRef(m, *near)
		op.Near = &n
	}
	return Call{
		Tier: core.TierHTTP, Op: op, HTTP: &core.HTTPRef{Method: method, Path: req.Path},
		Method: method, Path: req.Path, RawQuery: rawQuery, Header: header, Body: req.Body,
		GrantKind: c.Kind, GrantOp: OpHTTP, Template: c.Template,
	}, nil
}

// headers keeps the caller's headers when each name is on the manifest's request list; Content-Type comes with the
// body only.
func headers(m *manifest.Manifest, in http.Header) (http.Header, error) {
	out := http.Header{}
	var allowed []string
	if m.Headers != nil {
		allowed = m.Headers.Request
	}
	for k, vs := range in {
		ck := http.CanonicalHeaderKey(k)
		if ck == "Content-Type" {
			return nil, invalid("set the content type with content_type")
		}
		if !slices.ContainsFunc(allowed, func(a string) bool { return http.CanonicalHeaderKey(a) == ck }) {
			return nil, invalid("header %s is not on the connector's list", ck)
		}
		for _, v := range vs {
			if strings.ContainsAny(v, "\r\n\x00") {
				return nil, invalid("header %s has a control character", ck)
			}
			out.Add(ck, v)
		}
	}
	return out, nil
}

// ownerPattern returns the first owner pattern that matches and doesn't make the request weaker than the protocol
// default (kind).
func ownerPattern(owner []manifest.Pattern, kind string, match func(manifest.Pattern) bool) (manifest.Pattern, bool) {
	for _, p := range owner {
		if !match(p) {
			continue
		}
		if kind == manifest.KindWrite && p.As.Kind == manifest.KindRead {
			continue
		}
		return p, true
	}
	return manifest.Pattern{}, false
}

// opRef is the descriptor's op part of a class: an op route's ops (the first by reference names it; kind, risk and
// effects are the class's, and when several ops share the route they are all candidates, which policy decides the
// request as), a pattern by its id, or an unknown request by its kind alone.
func opRef(m *manifest.Manifest, c manifest.Class) core.OpRef {
	o := core.OpRef{Kind: c.Kind, Risk: c.Risk, Effects: append([]string{}, c.Effects...), Wire: manifest.WireSingle,
		ClassifiedBy: c.By}
	if o.Risk == 0 {
		o.Risk = 1
		if c.Kind == manifest.KindWrite {
			o.Risk = 2
		}
	}
	switch c.By {
	case manifest.ByOp:
		for i, ref := range c.Ops {
			id, v, err := manifest.ParseOpRef(ref)
			if err != nil {
				continue
			}
			if i == 0 {
				o.ID, o.Version = id, v
			}
			for _, op := range m.Ops {
				if op.ID == id && op.Version == v {
					o.Explicit = o.Explicit || op.Explicit
					for _, f := range op.Flow {
						if !slices.Contains(o.Flow, f) {
							o.Flow = append(o.Flow, f)
						}
					}
				}
			}
		}
		if o.ID == "" && len(c.Ops) > 0 {
			o.ID = c.Ops[0] // a pinned query: its id
		}
		if len(c.Ops) > 1 {
			o.Candidates = slices.Clone(c.Ops)
		}
	case manifest.ByPattern:
		if len(c.Ops) > 0 {
			o.ID = c.Ops[0]
		}
	}
	if o.Flow == nil {
		o.Flow = defaultFlow(o)
	}
	slices.Sort(o.Flow)
	return o
}

// defaultFlow is the flow of a request no op describes: a read brings content in from the service and may hold
// private data; a write that reaches people outside is a public sink.
func defaultFlow(o core.OpRef) []string {
	if o.Kind == manifest.KindRead {
		return []string{manifest.FlowPrivateData, manifest.FlowUntrustedContent}
	}
	if slices.Contains(o.Effects, "outward") {
		return []string{manifest.FlowPublicSink}
	}
	return []string{}
}

// DecodeBodyBase64 decodes a raw request's body_base64: standard base64, with or without padding. A body that
// isn't UTF-8 text travels this way, since a JSON string can't carry arbitrary bytes.
func DecodeBodyBase64(s string) ([]byte, error) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, "body_base64: not standard base64")
	}
	return b, nil
}

// Input is the stored form of a raw request: what a held call keeps and re-classifies once approved.
type Input struct {
	Method      string              `json:"method,omitempty"`
	Path        string              `json:"path,omitempty"`
	Query       map[string][]string `json:"query,omitempty"`
	Header      map[string][]string `json:"headers,omitempty"`
	Body        []byte              `json:"body,omitempty"`
	ContentType string              `json:"content_type,omitempty"`

	GraphQL       string         `json:"graphql,omitempty"`
	OperationName string         `json:"operation_name,omitempty"`
	Variables     map[string]any `json:"variables,omitempty"`
}

// InputOf returns the stored form of an HTTP request.
func InputOf(req HTTPRequest) Input {
	return Input{Method: req.Method, Path: req.Path, Query: req.Query, Header: req.Header, Body: req.Body,
		ContentType: req.ContentType}
}

// GraphQLInputOf returns the stored form of a GraphQL request.
func GraphQLInputOf(req GraphQLRequest) Input {
	return Input{GraphQL: req.Query, OperationName: req.OperationName, Variables: req.Variables}
}

// HTTPRequest returns the request a stored input holds.
func (in Input) HTTPRequest() HTTPRequest {
	return HTTPRequest{Method: in.Method, Path: in.Path, Query: in.Query, Header: in.Header, Body: in.Body,
		ContentType: in.ContentType}
}

// GraphQLRequest returns the GraphQL request a stored input holds.
func (in Input) GraphQLRequest() GraphQLRequest {
	return GraphQLRequest{Query: in.GraphQL, OperationName: in.OperationName, Variables: in.Variables}
}

// Marshal is the input's canonical JSON.
func (in Input) Marshal() (json.RawMessage, error) { return json.Marshal(in) }
