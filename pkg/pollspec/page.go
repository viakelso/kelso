package pollspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/manifest"
)

// ErrPage is returned for a page that is not JSON, or whose items pointer resolves to neither an array nor an
// object.
var ErrPage = errors.New("pollspec: page items not found")

// maxDepth bounds JSON nesting in a page; deeper documents are refused (encoding/json itself allows 10 000).
const maxDepth = 128

// decodePage decodes a page with numbers kept as written.
func decodePage(body []byte) (any, error) {
	if depthOver(body, maxDepth) {
		return nil, ErrPage
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || !atEnd(dec) {
		return nil, ErrPage
	}
	return v, nil
}

// atEnd reports whether a decoder consumed its whole input but white space: one JSON value, nothing after it.
func atEnd(dec *json.Decoder) bool {
	_, err := dec.Token()
	return err == io.EOF
}

// depthOver reports whether JSON text nests deeper than n (strings are skipped).
func depthOver(b []byte, n int) bool {
	d, str, esc := 0, false, false
	for _, c := range b {
		switch {
		case str:
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				str = false
			}
		case c == '"':
			str = true
		case c == '[' || c == '{':
			if d++; d > n {
				return true
			}
		case c == ']' || c == '}':
			d--
		}
	}
	return false
}

// tokens splits a JSON pointer (RFC 6901) into unescaped tokens; "" is the whole document.
func tokens(p string) ([]string, bool) {
	if p == "" {
		return nil, true
	}
	if !strings.HasPrefix(p, "/") {
		return nil, false
	}
	parts := strings.Split(p[1:], "/")
	for i, t := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(t, "~1", "/"), "~0", "~")
	}
	return parts, true
}

// at resolves a JSON pointer in a decoded document.
func at(v any, p string) (any, bool) {
	toks, ok := tokens(p)
	if !ok {
		return nil, false
	}
	for _, tok := range toks {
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

// text returns a string or a number as text; other values are not ids, versions or cursor values.
func text(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		return t.String(), true
	}
	return "", false
}

// itemsOf returns the items of a decoded page at the list pointer: an array is a list, an object is one item, and
// null is no items (services write an empty list as null).
func itemsOf(doc any, list string) ([]any, bool) {
	x, ok := at(doc, list)
	if !ok {
		// An object that leaves the list's key out has no items (Gmail's history list omits "history" when
		// nothing changed); anything else is not the kind's page.
		i := strings.LastIndexByte(list, '/')
		if i < 0 {
			return nil, false
		}
		parent, ok := at(doc, list[:i])
		obj, isObj := parent.(map[string]any)
		key := strings.NewReplacer("~1", "/", "~0", "~").Replace(list[i+1:])
		if _, has := obj[key]; !ok || !isObj || has {
			return nil, false
		}
		return nil, true
	}
	switch t := x.(type) {
	case nil:
		return nil, true
	case []any:
		return t, true
	case map[string]any:
		return []any{t}, true
	}
	return nil, false
}

// pageItems returns the items of a decoded page as the spec's item says: itemsOf at the list pointer, or, with
// item.order, the object members the order array names (manifest.OrderedItems).
func pageItems(doc any, it manifest.PollItem) ([]any, bool) {
	if it.Order == "" {
		return itemsOf(doc, it.List)
	}
	return manifest.OrderedItems(doc, it.List, it.Order)
}

// identify returns an item's id and version at the spec's pointers ("" where missing).
func identify(item any, idPtr, versionPtr string) Item {
	var it Item
	if x, ok := at(item, idPtr); ok {
		it.ID, _ = text(x)
	}
	if x, ok := at(item, versionPtr); ok {
		it.Version, _ = text(x)
	}
	return it
}

// scoped is the seen-set id of an item whose id is unique only within a container the item names at scope
// (manifest.PollItem.Scope: a search match's channel): the container and the id qualified as a fan-out qualifies
// them, so equal ids of two containers never suppress each other. An item without a usable container gets no id:
// it is delivered and never remembered (the gateway's per-event dedupe still absorbs it).
func scoped(item any, scope, id string) string {
	x, ok := at(item, scope)
	if !ok || id == "" {
		return ""
	}
	c, ok := text(x)
	if !ok || !containerID.MatchString(c) {
		return ""
	}
	return qualify(c, id)
}

// filterPage returns body with only the items keep(i) admits, at the list pointer. The page is re-encoded only
// when items are dropped: then it is encoded again, compacted, with object keys sorted and duplicate keys gone; the
// kept items keep their content. A page that is a single object is kept or dropped as a whole, never filtered.
func filterPage(body []byte, list string, keep []bool) ([]byte, error) {
	all := true
	for _, k := range keep {
		all = all && k
	}
	if all {
		return body, nil
	}
	toks, ok := tokens(list)
	if !ok {
		return nil, ErrPage
	}
	return filterAt(body, toks, keep, 0)
}

func filterAt(raw []byte, toks []string, keep []bool, depth int) ([]byte, error) {
	if depth > maxDepth {
		return nil, ErrPage
	}
	trimmed := bytes.TrimSpace(raw)
	if len(toks) == 0 {
		if len(trimmed) == 0 || trimmed[0] != '[' {
			return nil, ErrPage // an object page with keep[0] false is dropped by the caller, not filtered
		}
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil || len(elems) != len(keep) {
			return nil, ErrPage
		}
		out := make([]json.RawMessage, 0, len(elems))
		for i, e := range elems {
			if keep[i] {
				out = append(out, e)
			}
		}
		return json.Marshal(out)
	}
	switch {
	case len(trimmed) > 0 && trimmed[0] == '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, ErrPage
		}
		child, ok := obj[toks[0]]
		if !ok {
			return nil, ErrPage
		}
		next, err := filterAt(child, toks[1:], keep, depth+1)
		if err != nil {
			return nil, err
		}
		obj[toks[0]] = next
		return json.Marshal(obj)
	case len(trimmed) > 0 && trimmed[0] == '[':
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, ErrPage
		}
		i, err := strconv.Atoi(toks[0])
		if err != nil || i < 0 || i >= len(arr) || (len(toks[0]) > 1 && toks[0][0] == '0') {
			return nil, ErrPage
		}
		next, err := filterAt(arr[i], toks[1:], keep, depth+1)
		if err != nil {
			return nil, err
		}
		arr[i] = next
		return json.Marshal(arr)
	}
	return nil, ErrPage
}

// starValuesIn is starValues for a watch kind's pointer: a "*" over an item list with item.order reads the ordered
// object members, as pageItems does.
func starValuesIn(doc any, ptr string, it manifest.PollItem) []string {
	before, after, star := strings.Cut(ptr, "/*")
	if !star || it.Order == "" || before != it.List || (after != "" && !strings.HasPrefix(after, "/")) {
		return starValues(doc, ptr)
	}
	items, _ := manifest.OrderedItems(doc, it.List, it.Order)
	var out []string
	for _, x := range items {
		if y, ok := at(x, after); ok {
			if s, ok := text(y); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// filterOrdered returns body with only the ordered items keep(i) admits: the dropped items' keys leave the order
// array and their members leave the list object. The page is decoded and encoded again (numbers as written, keys
// sorted, no HTML escaping).
func filterOrdered(body []byte, it manifest.PollItem, keep []bool) ([]byte, error) {
	doc, err := decodePage(body)
	if err != nil {
		return nil, err
	}
	items, ok := manifest.OrderedItems(doc, it.List, it.Order)
	if !ok || len(items) != len(keep) {
		return nil, ErrPage
	}
	keys, _ := at(doc, it.Order)
	arr, _ := keys.([]any)
	lv, _ := at(doc, it.List)
	obj, _ := lv.(map[string]any)
	// The i-th item is the i-th key (first occurrence) that names a member; walk the array the same way.
	dropped := map[string]bool{}
	i := 0
	seen := map[string]bool{}
	for _, k := range arr {
		ks, isStr := k.(string)
		if !isStr || seen[ks] {
			continue
		}
		seen[ks] = true
		if _, has := obj[ks]; !has {
			continue
		}
		if !keep[i] {
			dropped[ks] = true
		}
		i++
	}
	var kept []any
	for _, k := range arr {
		if ks, isStr := k.(string); isStr && dropped[ks] {
			continue
		}
		kept = append(kept, k)
	}
	if kept == nil {
		kept = []any{}
	}
	for k := range dropped {
		delete(obj, k)
	}
	if !setAt(doc, it.Order, kept) {
		return nil, ErrPage
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, ErrPage
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// setAt replaces the value at a pointer (which must resolve, and not be the whole document) in a decoded document.
func setAt(doc any, p string, v any) bool {
	toks, ok := tokens(p)
	if !ok || len(toks) == 0 {
		return false
	}
	parent, ok := at(doc, p[:strings.LastIndexByte(p, '/')])
	if !ok {
		return false
	}
	last := toks[len(toks)-1]
	switch t := parent.(type) {
	case map[string]any:
		if _, has := t[last]; !has {
			return false
		}
		t[last] = v
		return true
	case []any:
		i, err := strconv.Atoi(last)
		if err != nil || i < 0 || i >= len(t) || (len(last) > 1 && last[0] == '0') {
			return false
		}
		t[i] = v
		return true
	}
	return false
}

// starValues returns the values at a pointer with one "*" over an array ("/*/updated_at", "/messages/*/ts"), or
// the single value of a pointer without one.
func starValues(doc any, ptr string) []string {
	before, after, star := strings.Cut(ptr, "/*")
	if !star {
		x, ok := at(doc, ptr)
		if !ok {
			return nil
		}
		s, ok := text(x)
		if !ok {
			return nil
		}
		return []string{s}
	}
	if after != "" && !strings.HasPrefix(after, "/") {
		return nil
	}
	arr, ok := at(doc, before)
	if !ok {
		return nil
	}
	list, ok := arr.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, it := range list {
		if x, ok := at(it, after); ok {
			if s, ok := text(x); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// MaxLinkHeader bounds the Link header pollspec reads.
const MaxLinkHeader = 8 << 10

// nextLink returns the rel="next" target of a Link header (RFC 8288), or "". A relative target resolves against
// base, the URL the answer came from (none: refused). Commas inside a target or a quoted parameter don't split
// link values.
func nextLink(h http.Header, base string) string {
	for _, v := range h.Values("Link") {
		if len(v) > MaxLinkHeader {
			return ""
		}
		for _, part := range splitLinks(v) {
			part = strings.TrimSpace(part)
			if !strings.HasPrefix(part, "<") {
				continue
			}
			end := strings.IndexByte(part, '>')
			if end < 0 {
				continue
			}
			target, params := part[1:end], part[end+1:]
			for p := range strings.SplitSeq(params, ";") {
				k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "rel") {
					continue
				}
				for r := range strings.FieldsSeq(strings.Trim(strings.TrimSpace(val), `"`)) {
					if strings.EqualFold(r, "next") {
						return resolveLink(target, base)
					}
				}
			}
		}
	}
	return ""
}

// splitLinks splits a Link header value at the commas between link values, not those inside <…> or "…".
func splitLinks(v string) []string {
	var out []string
	inURI, inQuote, start := false, false, 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case inQuote && c == '\\':
			i++
		case inQuote:
			inQuote = c != '"'
		case inURI:
			inURI = c != '>'
		case c == '<':
			inURI = true
		case c == '"':
			inQuote = true
		case c == ',':
			out = append(out, v[start:i])
			start = i + 1
		}
	}
	return append(out, v[start:])
}

// resolveLink returns target as an absolute URL: as it is when absolute, resolved against base when relative.
func resolveLink(target, base string) string {
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	if u.IsAbs() {
		return target
	}
	if base == "" {
		return ""
	}
	b, err := url.Parse(base)
	if err != nil || !b.IsAbs() {
		return ""
	}
	return b.ResolveReference(u).String()
}
