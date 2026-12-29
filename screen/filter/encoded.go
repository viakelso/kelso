package filter

import (
	"bytes"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/manifest"
)

// Encoded fields (screen.FieldMap.Encoded). A service may send text encoded: Gmail's message parts,
// raw messages and attachments are base64url. Before the field map is resolved, every string under a declared key
// is decoded in place, so the detectors, the echo passes and the item classifier read the text (a raw message's
// MIME and an HTML part go through the normaliser like any other text). The rendering encodes the screened text
// again the way it came, so the output keeps the service's shape with the markers inside.
//
// A value that doesn't decode to UTF-8 text (an image, a PDF, a string that isn't the encoding) can't be screened,
// except that a field declared Plain (an MCP image's data) holding characters the encoding never has is ordinary
// text, which the detectors read.
// Where a never_pass lock of the connection covers it, it is withheld as [kelso:withheld unreadable];
// elsewhere it passes as it came and its path is listed in the screening block's unscreened paths.

// encodedForm is how a decoded value was encoded, to encode the screened text the same way.
type encodedForm struct {
	enc    *base64.Encoding // padded
	padded bool
}

func (f encodedForm) encode(s string) string {
	out := f.enc.EncodeToString([]byte(s))
	if !f.padded {
		out = strings.TrimRight(out, "=")
	}
	return out
}

// decodeText decodes s as encoding and returns the text, or false when it isn't the encoding or not text.
func decodeText(s, encoding string) (string, encodedForm, bool) {
	trimmed := strings.TrimRight(s, "=")
	padded := len(trimmed) != len(s)
	try := []*base64.Encoding{base64.URLEncoding, base64.StdEncoding}
	if encoding == manifest.EncodingBase64 {
		try = []*base64.Encoding{base64.StdEncoding, base64.URLEncoding}
	}
	for _, e := range try {
		b, err := e.WithPadding(base64.NoPadding).DecodeString(trimmed)
		if err != nil {
			continue
		}
		if len(b) > MaxOutput || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			return "", encodedForm{}, false
		}
		return string(b), encodedForm{enc: e, padded: padded}, true
	}
	return "", encodedForm{}, false
}

// decodeEncoded decodes the encoded fields of the output in place (see above) and records their paths.
func (a *analysis) decodeEncoded() {
	if len(a.fm.Encoded) == 0 {
		return
	}
	a.decoded, a.opaque = map[string]encodedForm{}, map[string]string{}
	walkEncoded(a.root, a.fm.Encoded, func(path, text string, form encodedForm) {
		a.decoded[path] = form
	}, func(path, s string) {
		a.opaque[path] = s
	})
}

// DecodeEncoded decodes, in place, every string of root (a decoded JSON value) under a key that fields declare
// encoded and that decodes to UTF-8 text, as the filter reads it, and returns the paths decoded (concrete paths, in
// the filter's syntax). A value that isn't text is left as it is. The injection layer (gateway taint.Filter) reads
// the output the same way, so text a service sends encoded is screened for instructions as it is for data rules.
func DecodeEncoded(root any, fields []manifest.EncodedField) map[string]bool {
	out := map[string]bool{}
	walkEncoded(root, fields, func(path, _ string, _ encodedForm) { out[path] = true }, func(string, string) {})
	return out
}

// walkEncoded decodes the encoded fields under root in place: decoded is called for a value replaced by its text,
// opaque for one that isn't the encoding or isn't text (left as it is).
func walkEncoded(root any, fields []manifest.EncodedField, decoded func(path, text string, form encodedForm),
	opaque func(path, s string)) {
	if len(fields) == 0 {
		return
	}
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				p := childKey(path, k)
				if f, ok := manifest.FieldAt(fields, x, k); ok {
					if s, ok := c.(string); ok {
						if f.Plain && manifest.NotEncoding(s) {
							continue // not the encoding at all: ordinary text, screened as any other string
						}
						if t, form, ok := decodeText(s, f.Encoding); ok {
							x[k] = t
							decoded(p, t, form)
						} else {
							opaque(p, s)
						}
						continue
					}
				}
				walk(c, p)
			}
		case []any:
			for i, c := range x {
				walk(c, childIndex(path, i))
			}
		}
	}
	walk(root, "")
}

// lockedAny reports whether a never_pass lock of this connection covers scope, for any class.
func (a *analysis) lockedAny(scope map[string][]string) bool {
	for _, l := range a.locks {
		if len(l.NeverPass) > 0 && lockScope(l.Scope, scope) {
			return true
		}
	}
	return false
}

// encodedOut encodes a screened value at a decoded path again; other values are returned as they are.
func (a *analysis) encodedOut(path string, v any) any {
	f, ok := a.decoded[path]
	if !ok {
		return v
	}
	if s, ok := v.(string); ok {
		return f.encode(s)
	}
	return v
}
