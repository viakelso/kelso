package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Find is on the GET route by which an op that ends a kept item (Keep.End) looks for it. The request's body says which item is
// wanted (Wanted). It is for the broker, which doesn't send it to the service: the broker looks for the item in the answer and
// hands out nothing else of it. All fields are JSON pointers: Items into the answer, ID, At (Unix seconds) and Text into an item.
type Find struct {
	Items string   `json:"items"`
	ID    string   `json:"id"`
	At    string   `json:"at"`
	Text  string   `json:"text"`
	Show  []string `json:"show"`           // what is handed out of the item, never Text
	Keep  []string `json:"keep,omitempty"` // and of the answer around it: an error code, the cursor of the next page
}

// Wanted is the recorded item: by its id, or while that isn't known by its time and the TextDigest of its text. With all three it
// is both the item and a copy of it at that time.
type Wanted struct {
	ID     string `json:"id,omitempty"`
	At     int64  `json:"at,omitempty"`
	Digest string `json:"digest,omitempty"`
}

// maxFound bounds a value that Find hands out.
const maxFound = 1024

// PlainText is a text with the entities for &, < and > undone that a service may keep in their place.
func PlainText(text string) string {
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">").Replace(text)
}

// TextDigest is the SHA-256 (hex) of a text's PlainText.
func TextDigest(text string) string {
	sum := sha256.Sum256([]byte(PlainText(text)))
	return hex.EncodeToString(sum[:])
}

// Wants reads a request's body; an error if it doesn't name one item.
func (f *Find) Wants(body []byte) (w Wanted, err error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&w); err != nil || d.More() {
		return Wanted{}, fmt.Errorf("manifest: a wanted item that can't be read")
	}
	if sum, err := hex.DecodeString(w.Digest); (w.At != 0) != (w.Digest != "") || w.ID == "" && w.At == 0 || err != nil || w.Digest != "" && len(sum) != sha256.Size {
		return Wanted{}, fmt.Errorf("manifest: a wanted item has an id, or a time and a digest, or all of them")
	}
	return w, nil
}

// Answer is what of a service's answer may be handed out to whoever wants w; nil for one that is no JSON object.
func (f *Find) Answer(body []byte, w Wanted) []byte {
	var doc map[string]any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if d.Decode(&doc) != nil || doc == nil {
		return nil
	}
	found := []any{}
	list, _ := pointerAt(doc, f.Items)
	items, _ := list.([]any)
	for _, it := range items {
		id, _ := pointerAt(it, f.ID)
		at, _ := pointerAt(it, f.At)
		text, isText := pointerAt(it, f.Text)
		words, _ := text.(string)
		if w.ID != "" && id == any(w.ID) || w.At != 0 && isText && fmt.Sprint(at) == fmt.Sprint(w.At) && TextDigest(words) == w.Digest {
			found = append(found, only(it, f.Show))
		}
	}
	out := only(doc, f.Keep)
	put(out, f.Items, found)
	b, err := json.Marshal(out)
	if err != nil {
		return nil
	}
	return b
}

// only is an object of what of v is at pointers: short strings, numbers and booleans.
func only(v any, pointers []string) map[string]any {
	out := map[string]any{}
	for _, p := range pointers {
		x, ok := pointerAt(v, p)
		switch x := x.(type) {
		case string:
			ok = ok && len(x) <= maxFound
		case bool, json.Number:
		default:
			ok = false
		}
		if ok {
			put(out, p, x)
		}
	}
	return out
}

// put sets v at a pointer of plain names (lintFind).
func put(out map[string]any, pointer string, v any) {
	names := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	for _, n := range names[:len(names)-1] {
		next, ok := out[n].(map[string]any)
		if !ok {
			next = map[string]any{}
			out[n] = next
		}
		out = next
	}
	out[names[len(names)-1]] = v
}

// lintFind: only the op that ends a kept item has find, and it has it wherever it reads. Nobody's consent is asked for that op, so an
// answer that it got whole would be open to whoever signs its grants.
func (l *linter) lintFind(p string, op Op) {
	ends := l.m.Ends(op.ID) != ""
	for j, rt := range op.Routes {
		at := fmt.Sprintf("%s.routes[%d].find", p, j)
		f := rt.Find
		if f == nil {
			if ends && readRoute(rt) {
				l.add(at, "op_find", "the op that ends a kept item reads only with find")
			}
			continue
		}
		if !ends || rt.Method != "GET" || rt.File || rt.Host != "" {
			l.add(at, "op_find", "find is on a GET route of the op that ends a kept item (keep.end)")
		}
		plain := func(s string) bool {
			return strings.HasPrefix(s, "/") && validPointer(s) && !strings.Contains(s, "~") && !strings.Contains(s, "//") && !strings.HasSuffix(s, "/")
		}
		if !plain(f.Items) || !plain(f.ID) || !plain(f.At) || !plain(f.Text) || len(f.Show) == 0 || !slices.Contains(f.Show, f.ID) ||
			slices.ContainsFunc(slices.Concat(f.Show, f.Keep), func(s string) bool { return !plain(s) }) {
			l.add(at, "op_find", "items, id, at, text, show and keep are JSON pointers of plain names, and show has the id")
		}
		if slices.Contains(f.Show, f.Text) {
			l.add(at, "op_find", "the item's text isn't handed out")
		}
	}
}
