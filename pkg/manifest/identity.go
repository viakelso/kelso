package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// This file is a public contract (docs/design/36-contracts.md): where the items of a read op's
// output are and what identifies each, so that the item reference (pkg/eventref.ItemRef over connection, item type
// and item id) of an item read through an op equals the one of the same item in an event (23 Taint).

// ItemIdentity is a read op's item identity. A watch kind that reuses the op locates its items with PollItem, whose
// ID must equal Identity.ID; its events carry Type in subject.type (kit.Subject.Type, kit.WatchSpec.Item).
type ItemIdentity struct {
	// Type is the item type, fully qualified: "<connector>.<noun>" ("gitlab.issue", "google.mail.message"). It is the
	// only spelling: eventref, kit.Subject.Type, kit.WatchSpec.Item and the watch kinds' nouns all use it.
	Type string `json:"type"`
	// TypeAt, for an op whose items are of several types, is a JSON pointer to an item's own type, relative to the item
	// (a string). Type is then what the read is mostly of. An item whose type isn't one of the connector's has no
	// reference (TypeOf).
	TypeAt string `json:"type_at,omitempty"`
	// List is a JSON pointer to the items in the op's output: an array is a list of items, an object is one item;
	// "" is the whole output.
	List string `json:"list,omitempty"`
	// ID is a JSON pointer to the item id, relative to an item (a string or a number). With Scope empty the id must
	// be unique within a connection for the item type.
	ID string `json:"id"`
	// Scope, for a service whose ids are unique only within a container that the item itself doesn't name (a chat
	// message's ts within its channel), is the name of the canonical argument that names the container: of the op
	// and of every watch kind reusing it ("channel"). The item key is then ItemKey(the argument's value, the id).
	Scope string `json:"scope,omitempty"`
	// Version is a JSON pointer to the item's version, relative to an item (a string or a number), for an op whose
	// output carries one the service gives; VersionOrder says how two of them compare (the Version* constants), both
	// or neither. A result then names it next to the item's reference (screen.ItemRef.Version). The field is shown in
	// every fields preset (connectors/kit.CheckConnector).
	Version      string `json:"version,omitempty"`
	VersionOrder string `json:"version_order,omitempty"`
}

// TypeOf returns the type of an item that names at as its own (the value at TypeAt), "" for one that isn't a type of the
// same connector. Without TypeAt every item has Type.
func (id ItemIdentity) TypeOf(at string) string {
	if id.TypeAt == "" {
		return id.Type
	}
	connector, _, _ := strings.Cut(id.Type, ".")
	if len(at) > MaxItemTypeLen || !strings.HasPrefix(at, connector+".") || !validItemType(at) {
		return ""
	}
	return at
}

// MaxItemTypeLen bounds an item type read from an output.
const MaxItemTypeLen = 128

// How two versions of one item compare (ItemIdentity.VersionOrder, PollItem.VersionOrder; 23 Item versions). Versions
// of different items never compare.
const (
	// VersionTime: timestamps, shown in RFC 3339 form (ShownVersion), a later instant is a newer version. They compare as instants, not as strings: the
	// spelling (offset, fraction digits) may differ. Two changes within the service's clock step share a version.
	VersionTime = "time"
	// VersionNumber: decimal numbers, possibly with a fraction and beyond 64 bits; a larger one is newer.
	VersionNumber = "number"
	// VersionEquality: opaque; a different version is a different state, and which is newer can't be told.
	VersionEquality = "equality"
	// VersionFixed: set when the item is created and never changed by an edit, so it names the item's creation and
	// says nothing about later changes.
	VersionFixed = "fixed"
)

// VersionOrders are the values of a version_order.
var VersionOrders = []string{VersionTime, VersionNumber, VersionEquality, VersionFixed}

// MaxItemVersionLen bounds an item version shown outside the item.
const MaxItemVersionLen = 256

// ShownVersion returns the version v of an item whose versions compare by order as it is shown outside the item: v
// when it reads as a version (1..MaxItemVersionLen printable ASCII characters, no spaces), else "", since it stands
// outside the screened item and is never free text. A VersionTime version is an RFC 3339 timestamp: an offset the
// service writes without its colon ("+0000") gets it, the rest stays, and what is no timestamp gives "".
func ShownVersion(order, v string) string {
	if len(v) > MaxItemVersionLen || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return ""
	}
	if order != VersionTime {
		return v
	}
	if basicOffset.MatchString(v) {
		v = v[:len(v)-2] + ":" + v[len(v)-2:]
	}
	if _, err := time.Parse(time.RFC3339, v); err != nil {
		return ""
	}
	return v
}

// basicOffset matches a timestamp that ends in an offset without a colon.
var basicOffset = regexp.MustCompile(`T.*[+-][0-9]{4}$`)

// ItemKey returns the item id that item references hash (pkg/eventref.Item.ID): the id itself, or for a scoped
// identity the scope value and the id joined with ":", each with "%" and ":" percent-encoded so the join is
// unambiguous. The normaliser puts the same key in kit.Subject.ID.
func ItemKey(scope, id string) string {
	if scope == "" {
		return id
	}
	esc := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "%", "%25"), ":", "%3A") }
	return esc(scope) + ":" + esc(id)
}

// MaxItemIDLen bounds an item id (pkg/eventref.MaxFieldLen).
const MaxItemIDLen = 4096

// ErrItems is returned by ItemIDs for a document that is not JSON or whose list pointer resolves to neither an
// array nor an object.
var ErrItems = errors.New("manifest: items not found")

// ItemIDs returns the ids of the items of doc (an op output or a poll page), in order, located by list and id (an
// ItemIdentity's List and ID, or a PollItem's List and ID). An item without a usable id (missing, empty, not a
// string or number, longer than MaxItemIDLen) gets "": it has no item reference, so nothing can name it in
// kelso_taint_from, which fails safe. Numbers keep their JSON spelling.
func ItemIDs(doc []byte, list, id string) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return nil, ErrItems
	}
	at, ok := pointerAt(v, list)
	if !ok {
		return nil, ErrItems
	}
	var items []any
	switch t := at.(type) {
	case []any:
		items = t
	case map[string]any:
		items = []any{t}
	default:
		return nil, ErrItems
	}
	out := make([]string, len(items))
	for i, it := range items {
		x, ok := pointerAt(it, id)
		if !ok {
			continue
		}
		var s string
		switch t := x.(type) {
		case string:
			s = t
		case json.Number:
			s = t.String()
		}
		if len(s) <= MaxItemIDLen {
			out[i] = s
		}
	}
	return out, nil
}

// ItemIDsOf returns the ids of a poll page's items as a watch kind's PollItem locates them: ItemIDs for a list,
// and for a PollItem with Order the members of the object at List that the array at Order names, in its order (a
// key without a member, or a key that isn't a string, is skipped). An Order pointer that resolves to null or is
// missing from its parent object is no items.
func ItemIDsOf(doc []byte, it PollItem) ([]string, error) {
	if it.Order == "" {
		return ItemIDs(doc, it.List, it.ID)
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return nil, ErrItems
	}
	items, ok := OrderedItems(v, it.List, it.Order)
	if !ok {
		return nil, ErrItems
	}
	out := make([]string, len(items))
	for i, x := range items {
		if y, ok := pointerAt(x, it.ID); ok {
			var s string
			switch t := y.(type) {
			case string:
				s = t
			case json.Number:
				s = t.String()
			}
			if len(s) <= MaxItemIDLen {
				out[i] = s
			}
		}
	}
	return out, nil
}

// OrderedItems returns the items of a decoded page (encoding/json values) listed as an object's members: the
// members of the object at list that the array at order names, in its order. Keys that aren't strings, or name no
// member, are skipped; so is a repeated key after its first. A missing or null order or list is no items; anything
// else that isn't an array (order) or an object (list) is not such a page.
func OrderedItems(doc any, list, order string) ([]any, bool) {
	ov, ok := pointerAt(doc, order)
	if !ok || ov == nil {
		return nil, ok || absentMember(doc, order)
	}
	keys, isArr := ov.([]any)
	if !isArr {
		return nil, false
	}
	lv, ok := pointerAt(doc, list)
	if !ok || lv == nil {
		return nil, ok || absentMember(doc, list)
	}
	obj, isObj := lv.(map[string]any)
	if !isObj {
		return nil, false
	}
	out := make([]any, 0, len(keys))
	seen := make(map[string]bool, len(keys))
	for _, k := range keys {
		ks, isStr := k.(string)
		if !isStr || seen[ks] {
			continue
		}
		seen[ks] = true
		if x, has := obj[ks]; has {
			out = append(out, x)
		}
	}
	return out, true
}

// absentMember reports whether p's last token is a key its parent object doesn't have (an empty listing that
// leaves its key out).
func absentMember(doc any, p string) bool {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return false
	}
	parent, ok := pointerAt(doc, p[:i])
	obj, isObj := parent.(map[string]any)
	if !ok || !isObj {
		return false
	}
	_, has := obj[strings.NewReplacer("~1", "/", "~0", "~").Replace(p[i+1:])]
	return !has
}

// pointerAt resolves a JSON pointer (RFC 6901) in a value decoded by encoding/json; "" is the value itself.
func pointerAt(v any, p string) (any, bool) {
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

// ItemType returns a watch kind's item type: the kind without its change ("gitlab.issue.changed" → "gitlab.issue").
func ItemType(kind string) string {
	if i := strings.LastIndexByte(kind, '.'); i > 0 {
		return kind[:i]
	}
	return ""
}

// argNameRE is a canonical argument name.
var argNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// validItemType reports whether s is "<connector>.<noun>[.<sub-noun>]": op-id segments, at least two.
func validItemType(s string) bool {
	return brokerlocal.ValidOpID(s+".x") && strings.Contains(s, ".")
}
