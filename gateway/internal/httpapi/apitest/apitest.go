// Package apitest gives tests one well-formed request per operation of the OpenAPI document, so that a test over "every
// route" can't miss a new one. It never ships: only _test.go files import it.
package apitest

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"viakelso.com/kelso/api/openapi"
)

// Op is an operation of the document.
type Op struct {
	openapi.Operation
	spec *openapi3.Operation
}

// NeedsCaller reports whether the operation needs an authenticated caller. One that isn't built looks at nobody: it
// answers not_implemented to all alike, and counts here from the day it loses its mark.
func (o Op) NeedsCaller() bool { return o.HasScopes && !o.NotBuilt }

// Operations returns every operation of the document.
func Operations(t testing.TB) []Op {
	t.Helper()
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := openapi3.NewLoader().LoadFromData(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]Op, 0, len(ops))
	for _, o := range ops {
		spec := doc.Paths.Value(o.Route).GetOperation(o.Method)
		// Parameters of the path item apply to each of its operations.
		spec.Parameters = append(spec.Parameters, doc.Paths.Value(o.Route).Parameters...)
		out = append(out, Op{Operation: o, spec: spec})
	}
	return out
}

var client atomic.Uint32

// Request returns a request the server can bind: every required parameter has a value of its type, and a body has the
// operation's content type and is empty otherwise (`{}`). The values name nothing that exists. Each request comes from
// a client address of its own, so that the limits per address don't answer for the route.
func (o Op) Request(t testing.TB, origin string) *http.Request {
	t.Helper()
	path, query, header := o.Route, url.Values{}, http.Header{}
	for _, ref := range o.spec.Parameters {
		p := ref.Value
		if !p.Required {
			continue
		}
		v := value(t, o.ID+" "+p.Name, p.Schema)
		switch p.In {
		case openapi3.ParameterInPath:
			path = strings.ReplaceAll(path, "{"+p.Name+"}", v)
		case openapi3.ParameterInQuery:
			query.Set(p.Name, v)
		case openapi3.ParameterInHeader:
			header.Set(p.Name, v)
		default:
			t.Fatalf("%s: a required parameter in %q", o.ID, p.In)
		}
	}
	body, typ := "", ""
	if o.spec.RequestBody != nil {
		content := o.spec.RequestBody.Value.Content
		switch {
		case content["application/json"] != nil:
			body, typ = "{}", "application/json"
		case content["application/x-www-form-urlencoded"] != nil:
			body, typ = "x=x", "application/x-www-form-urlencoded"
		default:
			for typ = range content {
				body = "x"
			}
		}
	}
	u := origin + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	r := httptest.NewRequestWithContext(t.Context(), o.Method, u, strings.NewReader(body))
	if body == "" {
		r = httptest.NewRequestWithContext(t.Context(), o.Method, u, nil)
	} else {
		header.Set("Content-Type", typ)
	}
	r.Header = header
	var ip [4]byte
	binary.BigEndian.PutUint32(ip[:], 10<<24+client.Add(1))
	r.RemoteAddr = netip.AddrPortFrom(netip.AddrFrom4(ip), 1).String()
	return r
}

func value(t testing.TB, name string, ref *openapi3.SchemaRef) string {
	t.Helper()
	s := ref.Value
	switch {
	case len(s.Enum) > 0:
		return fmt.Sprint(s.Enum[0])
	case s.Type.Is("integer"):
		if s.Min != nil {
			return strconv.Itoa(int(*s.Min))
		}
		return "1"
	case s.Type.Is("boolean"):
		return "true"
	case s.Type.Is("string") && s.Format == "date-time":
		return "2026-01-01T00:00:00Z"
	case s.Type.Is("string"):
		return "x"
	}
	t.Fatalf("%s: no value for a parameter of this type", name)
	return ""
}
