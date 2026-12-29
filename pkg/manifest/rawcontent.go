package manifest

import (
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/netguard"
)

// Raw responses and the content pipeline. A raw response is screened with no op's field map, so a
// manifest can say two things about it: which fields the service sends encoded (Raw.Encoded: the filter decodes
// them, screens the text and encodes the result again, and withholds one it can't decode where a never_pass lock
// applies) and the field map of some responses (Raw.Content: the item a mail is, its sender and subject, so the
// auth_mail item class drops a sign-in mail whole as the typed ops do).

// ContentFor returns the field map of the raw response to method and path (relative to its raw base): the first
// Raw.Content entry that matches, loosely spelled, with the Raw.Encoded fields of every entry whose prefix holds
// path. nil when neither applies.
func (r *Raw) ContentFor(method, path string) *ContentMap {
	if r == nil {
		return nil
	}
	var out *ContentMap
	for _, c := range r.Content {
		if (Pattern{Match: PatternMatch{HTTP: &c.Match}}).MatchHTTPLoose(method, path) {
			cm := c.Content
			cm.Encoded = slices.Clone(cm.Encoded)
			out = &cm
			break
		}
	}
	for _, e := range r.Encoded {
		if !strings.HasPrefix(path, e.Prefix) {
			continue
		}
		if out == nil {
			out = &ContentMap{}
		}
		f := EncodedField{Key: e.Key, Encoding: e.Encoding}
		if !slices.Contains(out.Encoded, f) {
			out.Encoded = append(out.Encoded, f)
		}
	}
	return out
}

func knownEncoding(e string) bool { return e == EncodingBase64URL || e == EncodingBase64 }

// rawContent checks Raw.Encoded and Raw.Content: an encoded field names a key and a known encoding under a prefix
// that lies under one of the raw prefixes; a content entry matches by method and a valid path glob.
func (l *linter) rawContent() {
	r := l.m.Raw
	prefixes := r.AllPrefixes()
	for i, e := range r.Encoded {
		p := fmt.Sprintf("raw.encoded[%d]", i)
		if e.Key == "" || !knownEncoding(e.Encoding) {
			l.add(p, "raw_encoded_invalid", "an encoded field names a key and the encoding base64url or base64")
		}
		if err := netguard.CheckPath(e.Prefix); err != nil ||
			!slices.ContainsFunc(prefixes, func(pre string) bool { return RawPrefixHolds(pre, e.Prefix) || strings.HasPrefix(pre, e.Prefix) }) {
			l.add(p+".prefix", "raw_encoded_invalid", "the prefix is a path that holds or lies under a raw prefix")
		}
	}
	for i, c := range r.Content {
		p := fmt.Sprintf("raw.content[%d]", i)
		if _, err := ParsePathGlob(c.Match.Path); err != nil || len(c.Match.Methods) == 0 {
			l.add(p+".match", "raw_content_invalid", "a content entry matches methods and a path glob")
		}
		for j, e := range c.Content.Encoded {
			if e.Key == "" || !knownEncoding(e.Encoding) {
				l.add(fmt.Sprintf("%s.content.encoded[%d]", p, j), "raw_encoded_invalid", "an encoded field names a key and the encoding base64url or base64")
			}
		}
	}
}
