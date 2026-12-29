package manifest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Op labels for people (09 Labels for people, 30 Advanced settings). Every op carries a short user-facing label
// naming the action as a person would ("Comment on issues", "Move issues") and a one-line description of what it
// does in the service. They live in the connector's message catalog next to its manifest
// (api/manifests/<id>/messages/<locale>.json, keyed by op id), outside the manifest the broker enforces: English is
// required for every op, other locales may leave an op out and fall back to English.

// Limits on a label and a description, in characters.
const (
	MaxOpLabel       = 40
	MaxOpDescription = 120
)

// DefaultLocale is the locale every catalog must cover and every other one falls back to.
const DefaultLocale = "en"

// Locales lists the locales the first-party catalogs ship, DefaultLocale first.
var Locales = []string{DefaultLocale}

// OpMessage is one op's label and description in one locale.
type OpMessage struct {
	Label       string `json:"label"`
	Description string `json:"description"`
}

// Messages is one locale's catalog: op id to its label and description.
type Messages map[string]OpMessage

// DecodeMessages reads a catalog strictly (no unknown fields, one JSON object).
func DecodeMessages(b []byte) (Messages, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Messages
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: messages: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("manifest: messages: trailing data")
	}
	return m, nil
}

// LintMessages checks a connector's catalogs against its manifest (keyed by locale; DefaultLocale required):
//
//   - the default locale names every op, every locale names only ops of the manifest;
//   - a label is 1 to MaxOpLabel characters, a description 1 to MaxOpDescription, both one line of graphic
//     characters without leading or trailing space;
//   - in each locale, ops share a label only when they have the same categories and the same explicit flag: a
//     shared label shows them as one action, set together, so it must never put a high-risk op into a row a person
//     allowed as a write, nor an explicit op into a row a category's allow reaches.
func LintMessages(m Manifest, catalogs map[string]Messages) []Finding {
	l := &linter{m: m}
	ops := map[string]*Op{}
	for i := range m.Ops {
		ops[m.Ops[i].ID] = &m.Ops[i]
	}
	if _, ok := catalogs[DefaultLocale]; !ok {
		l.add("messages", "messages_default_locale", "no %s catalog", DefaultLocale)
	}
	for _, loc := range sortedKeys(catalogs) {
		cat := catalogs[loc]
		p := "messages/" + loc
		if loc == DefaultLocale {
			for _, o := range m.Ops {
				if _, ok := cat[o.ID]; !ok {
					l.add(p, "messages_missing_op", "%s has no label", o.ID)
				}
			}
		}
		type row struct {
			id       string
			cats     []string
			explicit bool
		}
		byLabel := map[string]row{}
		for _, id := range sortedKeys(cat) {
			msg := cat[id]
			op, ok := ops[id]
			if !ok {
				l.add(p+"."+id, "messages_unknown_op", "no op %s in the manifest", id)
				continue
			}
			checkText(l, p+"."+id+".label", msg.Label, MaxOpLabel)
			checkText(l, p+"."+id+".description", msg.Description, MaxOpDescription)
			r := row{id: id, cats: op.Categories(), explicit: op.Explicit}
			key := strings.ToLower(msg.Label)
			if prev, ok := byLabel[key]; ok {
				if !slices.Equal(prev.cats, r.cats) || prev.explicit != r.explicit {
					l.add(p+"."+id+".label", "messages_shared_label",
						"%q is also the label of %s, which differs in categories or explicit: ops share a label only when they act alike",
						msg.Label, prev.id)
				}
				continue
			}
			byLabel[key] = r
		}
	}
	return l.fs
}

// CheckMessages runs LintMessages and returns its findings as one error, or nil.
func CheckMessages(m Manifest, catalogs map[string]Messages) error {
	return findingsErr(LintMessages(m, catalogs))
}

func checkText(l *linter, path, s string, limit int) {
	n := utf8.RuneCountInString(s)
	switch {
	case n == 0:
		l.add(path, "messages_empty", "required")
	case n > limit:
		l.add(path, "messages_too_long", "%d characters, at most %d", n, limit)
	case strings.TrimSpace(s) != s:
		l.add(path, "messages_space", "leading or trailing space")
	case !utf8.ValidString(s) || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsGraphic(r) }) >= 0:
		l.add(path, "messages_control", "only graphic characters on one line")
	}
}
