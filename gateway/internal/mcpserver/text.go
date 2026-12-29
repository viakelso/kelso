package mcpserver

import (
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/gateway/internal/view"
)

// Bounds of connector-supplied text in tool metadata and refusal lines (02 rule 5: it is untrusted input).
const (
	maxTitle = 200
	maxText  = 1000
)

// cleanText makes connector-supplied text safe to show a model or a person: one line (runs of white space become
// one space), without control or format characters (bidi overrides, zero-width characters, invalid UTF-8), and at
// most max characters, an ellipsis marking a cut.
func cleanText(s string, max int) string {
	var b strings.Builder
	n, space := 0, false
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			continue
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r):
			continue
		}
		if n >= max {
			b.WriteString("…")
			break
		}
		if space {
			b.WriteByte(' ')
			n++
			space = false
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// cleanSchemaText cleans the human-readable annotations (title, description) of every schema in v, in place.
func cleanSchemaText(v any) { cleanIn(v, false) }

func cleanIn(v any, names bool) {
	switch x := v.(type) {
	case map[string]any:
		if names {
			for _, c := range x {
				cleanIn(c, false)
			}
			return
		}
		for k, c := range x {
			switch k {
			case "title", "description":
				if str, ok := c.(string); ok {
					x[k] = cleanText(str, maxText)
					continue
				}
			}
			if !dataKeywords[k] {
				cleanIn(c, nameMaps[k])
			}
		}
	case []any:
		for _, c := range x {
			cleanIn(c, false)
		}
	}
}

// cleanSchemaJSON is cleanSchemaText on an encoded schema; a schema that doesn't decode is dropped.
func cleanSchemaJSON(raw json.RawMessage) json.RawMessage {
	v, err := decodeJSON(raw)
	if err != nil {
		return nil
	}
	cleanSchemaText(v)
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// cleanIdentity makes an identity safe to show a model wherever it reads one (tool descriptions, the account enum's
// description, instructions, results and refusals): view.CleanIdentity, one line, no instruction framing, at most
// view.MaxIdentity characters.
func cleanIdentity(s string) string { return view.CleanIdentity(s) }
