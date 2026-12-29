package pollspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ErrTemplate is returned when a request can't be built: a placeholder names an argument the source doesn't have,
// a value isn't a scalar, or a path placeholder would be empty.
var ErrTemplate = errors.New("pollspec: request template can't be filled")

var placeholderRE = regexp.MustCompile(`\{[^{}]*\}`)

// bodyPlaceholderRE matches the placeholders of a JSON body template. A body's strings hold text with braces of
// their own (a GraphQL query), so only {args.<name>} and {cursor.<name>} are placeholders there; other braces are
// literal text.
var bodyPlaceholderRE = regexp.MustCompile(`\{(?:args\.[A-Za-z0-9_]+|cursor\.[a-z]+)\}`)

// Placeholders of the cursor. {cursor.page} is where a template wants the continuation of a listing (a GraphQL
// body's "after"); without it the continuation goes to the spec's pages.param.
const (
	phSince  = "cursor.since"
	phToken  = "cursor.token" //nolint:gosec // G101: a placeholder name, not a credential
	phOffset = "cursor.offset"
	phPage   = "cursor.page"
)

// filler fills placeholders from the arguments and the cursor values of one request.
type filler struct {
	args   map[string]any
	cursor map[string]string // placeholder name → value ("" means none yet)
}

// scalar returns an argument as text: strings as they are, integers in decimal, booleans as true/false; lists of
// scalars joined with ",". Anything else is not a value a request can carry.
func scalar(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case uint64:
		return strconv.FormatUint(t, 10), true
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1<<53 {
			return strconv.FormatInt(int64(t), 10), true
		}
		return "", false
	case json.Number:
		return t.String(), true
	case []any:
		parts := make([]string, 0, len(t))
		for _, x := range t {
			if _, nested := x.([]any); nested {
				return "", false
			}
			s, ok := scalar(x)
			if !ok {
				return "", false
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, ","), true
	}
	return "", false
}

// value returns a placeholder's text; ok is false for an unknown placeholder or argument. A cursor placeholder
// without a value yet gives "" and ok.
func (f filler) value(ph string) (string, bool, error) {
	name := strings.TrimSuffix(strings.TrimPrefix(ph, "{"), "}")
	if strings.HasPrefix(name, "cursor.") {
		v, ok := f.cursor[name]
		if !ok && name != phPage {
			return "", false, fmt.Errorf("%w: %s doesn't fit the cursor kind", ErrTemplate, name)
		}
		return v, v != "", nil
	}
	arg, ok := strings.CutPrefix(name, "args.")
	if !ok {
		return "", false, fmt.Errorf("%w: unknown placeholder", ErrTemplate)
	}
	v, ok := f.args[arg]
	if !ok {
		return "", false, fmt.Errorf("%w: argument %q missing", ErrTemplate, arg)
	}
	s, ok := scalar(v)
	if !ok {
		return "", false, fmt.Errorf("%w: argument %q is not a scalar", ErrTemplate, arg)
	}
	return s, true, nil
}

// path fills a path template; every value is path-escaped, and none may be empty, a dot segment or hold a slash
// (the broker's path rules refuse encoded slashes and dot segments, so such a source could never poll).
func (f filler) path(tpl string) (string, error) {
	var err error
	out := placeholderRE.ReplaceAllStringFunc(tpl, func(ph string) string {
		v, ok, e := f.value(ph)
		if e == nil && (!ok || v == "") {
			e = fmt.Errorf("%w: empty path value", ErrTemplate)
		}
		if e == nil && (v == "." || v == ".." || strings.ContainsAny(v, "/\\")) {
			e = fmt.Errorf("%w: a path value is a dot segment or holds a slash", ErrTemplate)
		}
		if e != nil && err == nil {
			err = e
		}
		return url.PathEscape(v)
	})
	return out, err
}

// query fills the query template. A parameter whose template is exactly a cursor placeholder without a value yet
// is left out (the first poll lists from the start); other empty values stay.
func (f filler) query(tpl map[string]string) (url.Values, error) {
	q := url.Values{}
	for _, k := range slices.Sorted(mapsKeys(tpl)) {
		t := tpl[k]
		if m := placeholderRE.FindString(t); m == t && strings.HasPrefix(t, "{cursor.") {
			v, ok, err := f.value(t)
			if err != nil {
				return nil, err
			}
			if ok {
				q.Set(k, v)
			}
			continue
		}
		var err error
		v := placeholderRE.ReplaceAllStringFunc(t, func(ph string) string {
			s, _, e := f.value(ph)
			if e != nil && err == nil {
				err = e
			}
			return s
		})
		if err != nil {
			return nil, err
		}
		q.Set(k, v)
	}
	return q, nil
}

func mapsKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// body fills a JSON body template: a string that is exactly a placeholder becomes the typed argument (or the
// cursor value). An object member whose whole value is a cursor placeholder without a value yet is left out of its
// object; in an array such a placeholder becomes null. Placeholders inside other strings are replaced by their text.
func (f filler) body(tpl json.RawMessage) ([]byte, error) {
	if len(bytes.TrimSpace(tpl)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(tpl))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || !atEnd(dec) {
		return nil, fmt.Errorf("%w: body is not JSON", ErrTemplate)
	}
	out, err := f.fillJSON(v, "", 0)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// GraphQLDocumentKey is the body key whose string is a GraphQL document. No placeholder may appear in it: a value
// spliced into a document could change it (GraphQL escaping isn't JSON escaping), so arguments travel as
// variables, each a whole JSON string value elsewhere in the body.
const GraphQLDocumentKey = "query"

// BodyPlaceholderError reports whether a body template breaks the placeholder rules: a placeholder in a GraphQL
// document (GraphQLDocumentKey), or a body that isn't one JSON value. The manifest lint and the broker both refuse it.
func BodyPlaceholderError(tpl []byte) error {
	if len(bytes.TrimSpace(tpl)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(tpl))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || !atEnd(dec) {
		return fmt.Errorf("%w: body is not JSON", ErrTemplate)
	}
	return checkBody(v, "", 0)
}

func checkBody(v any, key string, depth int) error {
	if depth > 32 {
		return fmt.Errorf("%w: body too deep", ErrTemplate)
	}
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if err := checkBody(x, k, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, x := range t {
			if err := checkBody(x, key, depth+1); err != nil {
				return err
			}
		}
	case string:
		if key == GraphQLDocumentKey && bodyPlaceholderRE.MatchString(t) {
			return fmt.Errorf("%w: a placeholder in a GraphQL document; pass it as a variable", ErrTemplate)
		}
	}
	return nil
}

func (f filler) fillJSON(v any, key string, depth int) (any, error) {
	if depth > 32 {
		return nil, fmt.Errorf("%w: body too deep", ErrTemplate)
	}
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			// A member whose whole value is a cursor placeholder without a value yet is left out, as the query
			// rule does: some services refuse a null continuation (Notion's start_cursor).
			if empty, err := f.emptyCursor(x); err != nil {
				return nil, err
			} else if empty {
				delete(t, k)
				continue
			}
			y, err := f.fillJSON(x, k, depth+1)
			if err != nil {
				return nil, err
			}
			t[k] = y
		}
		return t, nil
	case []any:
		for i, x := range t {
			y, err := f.fillJSON(x, key, depth+1)
			if err != nil {
				return nil, err
			}
			t[i] = y
		}
		return t, nil
	case string:
		if key == GraphQLDocumentKey && bodyPlaceholderRE.MatchString(t) {
			return nil, fmt.Errorf("%w: a placeholder in a GraphQL document; pass it as a variable", ErrTemplate)
		}
		if m := bodyPlaceholderRE.FindString(t); m == t && m != "" {
			name := strings.Trim(m, "{}")
			if arg, ok := strings.CutPrefix(name, "args."); ok {
				a, ok := f.args[arg]
				if !ok {
					return nil, fmt.Errorf("%w: argument %q missing", ErrTemplate, arg)
				}
				// A typed value: a scalar or a list of scalars, never an object.
				if _, ok := scalar(a); !ok {
					return nil, fmt.Errorf("%w: argument %q is not a scalar", ErrTemplate, arg)
				}
				return a, nil
			}
			s, ok, err := f.value(m)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, nil
			}
			return s, nil
		}
		var err error
		// A placeholder inside text: its value becomes part of the string, escaped when the body is encoded.
		s := bodyPlaceholderRE.ReplaceAllStringFunc(t, func(ph string) string {
			x, _, e := f.value(ph)
			if e != nil && err == nil {
				err = e
			}
			return x
		})
		return s, err
	}
	return v, nil
}

// emptyCursor reports whether v is a string that is exactly a {cursor.*} placeholder without a value yet.
func (f filler) emptyCursor(v any) (bool, error) {
	t, ok := v.(string)
	if !ok || !strings.HasPrefix(t, "{cursor.") {
		return false, nil
	}
	if m := bodyPlaceholderRE.FindString(t); m != t {
		return false, nil
	}
	_, has, err := f.value(t)
	return !has && err == nil, err
}

// usesPage reports whether a request template has the {cursor.page} placeholder.
func usesPage(path string, query map[string]string, body json.RawMessage) bool {
	return usesPlaceholder(phPage, path, query, body)
}

// usesPlaceholder reports whether the request template holds {cursor.<name>}.
func usesPlaceholder(name, path string, query map[string]string, body json.RawMessage) bool {
	ph := "{" + name + "}"
	if strings.Contains(path, ph) || bytes.Contains(body, []byte(ph)) {
		return true
	}
	for _, v := range query {
		if strings.Contains(v, ph) {
			return true
		}
	}
	return false
}
