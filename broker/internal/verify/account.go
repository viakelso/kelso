package verify

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// MaxAccountJSON bounds the response body AccountID parses.
const MaxAccountJSON = 4 << 20

// AccountID extracts a service account id from a JSON document by JSON pointers (RFC 6901), as manifests declare
// it (06 Identity probe): each pointer must name a string or a number (numbers in their JSON text form, so a
// numeric GitHub user id stays exact); several values are joined with ":", each with "%" and ":" percent-encoded so
// the join is unambiguous; lower lower-cases the result. It reports
// false for anything else: invalid or oversize JSON, a missing member, another type, an empty value.
func AccountID(doc []byte, pointers []string, lower bool) (string, bool) {
	if len(pointers) == 0 || len(doc) > MaxAccountJSON {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return "", false
	}
	parts := make([]string, 0, len(pointers))
	for _, p := range pointers {
		x, ok := Pointer(v, p)
		if !ok {
			return "", false
		}
		var s string
		switch t := x.(type) {
		case string:
			s = t
		case json.Number:
			s = t.String()
		default:
			return "", false
		}
		if s == "" {
			return "", false
		}
		if len(pointers) > 1 {
			s = strings.ReplaceAll(strings.ReplaceAll(s, "%", "%25"), ":", "%3A")
		}
		parts = append(parts, s)
	}
	id := strings.Join(parts, ":")
	if lower {
		id = strings.ToLower(id)
	}
	return id, true
}

// Pointer resolves a JSON pointer (RFC 6901) in a value decoded by encoding/json. "" is the whole document.
func Pointer(v any, p string) (any, bool) {
	if p == "" {
		return v, true
	}
	if !strings.HasPrefix(p, "/") {
		return nil, false
	}
	for _, tok := range strings.Split(p[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch t := v.(type) {
		case map[string]any:
			x, ok := t[tok]
			if !ok {
				return nil, false
			}
			v = x
		case []any:
			if tok == "" || (len(tok) > 1 && tok[0] == '0') {
				return nil, false
			}
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(t) {
				return nil, false
			}
			v = t[i]
		default:
			return nil, false
		}
	}
	return v, true
}
