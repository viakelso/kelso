package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"slices"
	"strings"
)

// A GraphQL document pin (09 Tier 3, 04 Compromised gateway). A route of a single-URL GraphQL
// API carries `documents`: the hashes of the fixed documents its op sends. The route alone does not tell a query
// from a mutation, and the request hash binds whatever body the gateway chose, so without the pin a read grant
// (which a read-only ceiling lets through) could carry any mutation. With it, the broker refuses at step 8, before
// anything is sent, a request on that route whose body is not exactly one of the pinned documents.

// ErrDocument is the one error CheckDocument returns: which part failed is not reported.
var ErrDocument = errors.New("manifest: request is not a pinned GraphQL document")

// documentPrefix starts every document hash.
const documentPrefix = "sha256:"

// NormalizeDocument is the document text a hash covers: every run of GraphQL white space or line terminators
// (space, tab, LF, CR) becomes one space, and leading and trailing white space is dropped. Nothing else is
// rewritten, so two texts with one normal form are the same document token for token.
func NormalizeDocument(q string) string {
	return strings.Join(strings.FieldsFunc(q, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}), " ")
}

// DocumentHash is the manifest's form of a pinned document: "sha256:" and the lower-case hex SHA-256 of the
// normalized text.
func DocumentHash(q string) string {
	s := sha256.Sum256([]byte(NormalizeDocument(q)))
	return documentPrefix + hex.EncodeToString(s[:])
}

// validDocumentHash reports whether h has the form DocumentHash gives.
func validDocumentHash(h string) bool {
	x, ok := strings.CutPrefix(h, documentPrefix)
	if !ok || len(x) != 2*sha256.Size {
		return false
	}
	return strings.Trim(x, "0123456789abcdef") == ""
}

// CheckDocument checks a request on a route against the route's pinned documents; a route without documents
// passes. contentType and contentEncoding are the request's headers (empty when absent), rawQuery its URL query.
// The request passes only when:
//   - its URL has no query (some servers take a document from ?query= on a POST too) and its body is not encoded;
//   - its content type is application/json, with no parameter but charset=utf-8 (the broker reads the body as
//     UTF-8; another charset would let the service read other text), and its body one JSON object whose members are query (a string),
//     operationName (a string or null) and variables (an object or null), each at most once (no batch, no
//     extensions, no persisted-query hash, no duplicate key that two parsers could read differently);
//   - the hash of its query is one of the route's documents.
func CheckDocument(rt Route, contentType, contentEncoding, rawQuery string, body []byte) error {
	if len(rt.Documents) == 0 {
		return nil
	}
	_, err := checkDocument(rt.Documents, contentType, contentEncoding, rawQuery, body)
	return err
}

// checkDocument is CheckDocument against a list of document hashes; it returns the hash the request carries.
func checkDocument(docs []string, contentType, contentEncoding, rawQuery string, body []byte) (string, error) {
	q, err := documentBody(contentType, contentEncoding, rawQuery, body)
	if err != nil {
		return "", ErrDocument
	}
	h := DocumentHash(q)
	if !slices.Contains(docs, h) {
		return "", ErrDocument
	}
	return h, nil
}

// documentBody checks a GraphQL request's shape as CheckDocument does (URL query, encoding, content type and body)
// and returns its query.
func documentBody(contentType, contentEncoding, rawQuery string, body []byte) (string, error) {
	if rawQuery != "" || contentEncoding != "" {
		return "", ErrDocument
	}
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || mt != "application/json" {
		return "", ErrDocument
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return "", ErrDocument
		}
	}
	return documentQuery(body)
}

// Pinned reports whether a classified raw request (http.raw) matched a route with pinned documents. The broker
// refuses such a request: the raw tier is no way around the pin. A single-URL GraphQL API is reached through its
// typed ops, whose grants name one op and so one set of documents.
func (c Class) Pinned() bool {
	return slices.ContainsFunc(c.Matches, func(m RouteMatch) bool { return len(m.Route.Documents) > 0 })
}

// documentQuery returns the query of a GraphQL request body, checking its shape (CheckDocument).
func documentQuery(body []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", ErrDocument
	}
	seen := map[string]bool{}
	var query *string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return "", ErrDocument
		}
		k, _ := t.(string)
		if seen[k] {
			return "", ErrDocument
		}
		seen[k] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return "", ErrDocument
		}
		null := string(v) == "null"
		switch k {
		case "query":
			var s string
			if err := json.Unmarshal(v, &s); err != nil || null {
				return "", ErrDocument
			}
			query = &s
		case "operationName":
			var s string
			if err := json.Unmarshal(v, &s); err != nil && !null {
				return "", ErrDocument
			}
		case "variables":
			if !null && (len(v) == 0 || v[0] != '{') {
				return "", ErrDocument
			}
		default:
			return "", ErrDocument
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return "", ErrDocument
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", ErrDocument
	}
	if query == nil {
		return "", ErrDocument
	}
	return *query, nil
}
