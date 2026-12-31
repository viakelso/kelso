package approvals

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/jcs"
	"viakelso.com/kelso/pkg/manifest"
)

// ErrBinding is wrapped by every BuildBinding failure. Messages name the bind field, never its value.
var ErrBinding = errors.New("approvals: binding")

// Binding is what an approval statement signs about the target (06 Approval statement): bind and bh go into the
// statement, and Absent names the declared fields no request carries.
type Binding struct {
	// Bind maps a field carried as a route parameter to its value. A query parameter with several values is
	// bound under the key field+"[]" to the JCS JSON array of its values, so ["a,b"] and ["a","b"] differ and
	// neither can pass for a single value.
	Bind map[string]string
	// BH maps the JSON pointer of a field carried as a top-level member of the JSON object bodies to
	// SHA-256(JCS(value)); nil when no field is in a body, so the statement omits it.
	BH map[string][32]byte
	// Absent lists, in declaration order, the bind fields no request carries at all. Some describe the target
	// without being sent (the base branch of a GitHub pull request merge is implied by the pull request); they are
	// not signed, and the caller shows them to the approver as not bound (a risk note).
	Absent []string
}

// BuildBinding computes the Binding of an op's bind fields (the manifest's `bind`, 09 Manifest) for the requests
// the op will send. A bound field must be carried by every request that could carry it ("route parameters every
// request must carry", 06):
//
//   - as a route parameter (path, then query): by every request, with the same value;
//   - as a body member: by every request with a JSON object body, with the same value (by hash).
//
// A field some requests carry and others don't is an error (the statement would name the target of one request
// only), as are differing values, a query value that isn't UTF-8, and a body declared as JSON (or undeclared)
// that isn't unambiguous JSON. Errors name the field, never its value.
func BuildBinding(fields []string, reqs []kit.Request) (Binding, error) {
	out := Binding{Bind: map[string]string{}}
	fail := func(format string, a ...any) (Binding, error) {
		return Binding{}, fmt.Errorf("%w: "+format, append([]any{ErrBinding}, a...)...)
	}
	for _, f := range fields {
		if f == "" {
			return fail("empty bind field")
		}
		ptr := "/" + escapePointer(f)
		var (
			key, val       string
			sum            [32]byte
			inRoute        int
			inBody, bodied int
		)
		for i := range reqs {
			r := &reqs[i]
			k, v, ok, err := routeParam(r, f)
			if err != nil {
				return fail("%q in request %d: %w", f, i, err)
			}
			if ok {
				if inRoute > 0 && (k != key || v != val) {
					return fail("requests carry different values for %q", f)
				}
				key, val = k, v
				inRoute++
			}
			raw, isObject, ok, err := bodyMember(r, f)
			if err != nil {
				return fail("body of request %d: %w", i, err)
			}
			if isObject {
				bodied++
			}
			if !ok {
				continue
			}
			h, err := grant.JSONHash(raw)
			if err != nil {
				return fail("%q is not canonical JSON: %w", f, err)
			}
			if inBody > 0 && [32]byte(h) != sum {
				return fail("requests carry different values for %q", f)
			}
			sum = [32]byte(h)
			inBody++
		}
		switch {
		case inRoute == 0 && inBody == 0:
			out.Absent = append(out.Absent, f)
		case inRoute > 0 && inRoute < len(reqs):
			return fail("%q is a route parameter of only some of the requests", f)
		case inBody > 0 && inBody < bodied:
			return fail("%q is a member of only some of the request bodies", f)
		}
		if inRoute > 0 {
			out.Bind[key] = val
		}
		if inBody > 0 {
			if out.BH == nil {
				out.BH = map[string][32]byte{}
			}
			out.BH[ptr] = sum
		}
	}
	return out, nil
}

// InputRequests stands in for the requests of a held write whose plan has none (it read and found nothing to send,
// or failed after its reads): for each of the op's routes, a request carrying only its path parameters, each the
// input member of that name (a string, or an integer as written), as op code fills them. BuildBinding over them binds
// the route parameters a planned request carries, so the statement binds the target either way and its bind doesn't
// tell whether the write would change anything. A route with a parameter the input doesn't hold so is left out.
func InputRequests(routes []manifest.Route, input json.RawMessage) []kit.Request {
	var in map[string]json.RawMessage
	if json.Unmarshal(input, &in) != nil {
		return nil
	}
	var out []kit.Request
	for _, rt := range routes {
		if rt.Tool != nil {
			continue // its arguments have the tool's names, not the input's
		}
		params := map[string]string{}
		for _, name := range kit.Placeholders(rt.Path) {
			v, ok := scalarMember(in[name])
			if !ok {
				params = nil
				break
			}
			params[name] = v
		}
		if params != nil {
			out = append(out, kit.Request{Method: rt.Method, PathTemplate: rt.Path, PathParams: params})
		}
	}
	return out
}

// scalarMember renders an input member as a path parameter: a string as it is, an integer as written.
func scalarMember(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, true
	}
	t := strings.TrimSpace(string(raw))
	if _, err := strconv.ParseInt(t, 10, 64); err == nil {
		return t, true
	}
	return "", false
}

// routeParam returns the bind key and value of route parameter f: a path parameter, or else a query parameter
// (several values are a JCS array under f+"[]").
func routeParam(r *kit.Request, f string) (key, value string, ok bool, err error) {
	if v, ok := r.PathParams[f]; ok {
		return f, v, true, nil
	}
	vs, ok := r.Query[f]
	switch {
	case !ok || len(vs) == 0:
		return "", "", false, nil
	case len(vs) == 1:
		return f, vs[0], true, nil
	}
	for _, v := range vs {
		if !utf8.ValidString(v) {
			return "", "", false, errors.New("query value is not UTF-8")
		}
	}
	raw, err := json.Marshal(vs)
	if err != nil {
		return "", "", false, err
	}
	c, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", "", false, err
	}
	return f + "[]", string(c), true, nil
}

// bodyMember returns the raw JSON of member f of a JSON object body, and whether the body is a JSON object at all.
// A body that is empty, JSON but not an object, or declared as another media type than JSON has no members; a body
// declared as JSON (or undeclared) that isn't unambiguous JSON is an error, because a binding over it couldn't be
// checked.
func bodyMember(r *kit.Request, f string) (member json.RawMessage, isObject, ok bool, err error) {
	b := bytes.TrimSpace(r.Body)
	if len(b) == 0 {
		return nil, false, false, nil
	}
	if ct := strings.ToLower(r.ContentType); ct != "" && !strings.Contains(ct, "json") {
		return nil, false, false, nil
	}
	// jcs refuses what JSON parsers disagree on (duplicate members, lone surrogates), so the member read here is
	// the one the broker and the upstream see.
	if err := jcs.Valid(b); err != nil {
		return nil, false, false, errors.New("not unambiguous JSON")
	}
	if b[0] != '{' {
		return nil, false, false, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		return nil, false, false, errors.New("not a JSON object")
	}
	v, ok := obj[f]
	return v, true, ok, nil
}

// escapePointer escapes a member name as a JSON pointer reference token (RFC 6901).
func escapePointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}
