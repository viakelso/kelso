package kit

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Summaries (09 Operation definition): a template over summary-safe input fields, e.g.
//
//	Comment on {owner}/{repo}#{number}: "{body|trim:60}"
//
// {connection} is the connection's label. A field tagged summary or summary_safe may appear as {name}; a field
// tagged summary_trim=N only as {name|trim:n} with n ≤ N. Sensitive fields never appear. Rendered values have
// control and bidirectional formatting characters removed and whitespace collapsed. An empty value renders as "–".
//
// A placeholder may also name a target that isn't an input field (Op.RuleFields computes it, Op.Targets canonicalises it): an op whose
// input names its place only inside another text says by it what the rules see.
//
// An optional part is in brackets and holds at least one placeholder: it is left out when every placeholder in it is
// empty, so an op with many optional filters names only those it was given:
//
//	Search pages[ in space {space}][: "{text|trim:60}"]
//
// Brackets don't nest, and a bracket outside a part is an error (there is no escaping).

// MaxSummaryTrim is the largest n in {field|trim:n} (long text appears at most 80 characters).
const MaxSummaryTrim = 80

// Caps on rendered summaries, in characters.
const (
	maxSummaryValue = 200
	maxSummary      = 500
)

// summaryPart is a literal (name == "") or a placeholder; group numbers the optional part it is in (0: none).
type summaryPart struct {
	lit   string
	name  string
	trim  int
	group int
}

// parseSummary splits a template into parts. A "{" that doesn't start a well-formed placeholder is an error, and so
// is a bracket that doesn't open or close an optional part with a placeholder in it; there is no escaping.
func parseSummary(tpl string) ([]summaryPart, error) {
	var parts []summaryPart
	group, groups, placeholders := 0, 0, 0
	for tpl != "" {
		i := strings.IndexAny(tpl, "{}[]")
		if i < 0 {
			parts = append(parts, summaryPart{lit: tpl, group: group})
			break
		}
		if i > 0 {
			parts = append(parts, summaryPart{lit: tpl[:i], group: group})
		}
		switch tpl[i] {
		case '}':
			return nil, errors.New("summary has a stray }")
		case '[':
			if group != 0 {
				return nil, errors.New("summary has a [ inside an optional part")
			}
			groups++
			group, placeholders = groups, 0
			tpl = tpl[i+1:]
			continue
		case ']':
			if group == 0 {
				return nil, errors.New("summary has a stray ]")
			}
			if placeholders == 0 {
				return nil, errors.New("summary has an optional part without a placeholder")
			}
			group = 0
			tpl = tpl[i+1:]
			continue
		}
		j := strings.IndexByte(tpl[i:], '}')
		if j < 0 {
			return nil, errors.New("summary has an unclosed {")
		}
		body := tpl[i+1 : i+j]
		name, mod, hasMod := strings.Cut(body, "|")
		p := summaryPart{name: name, group: group}
		if !validName(name) {
			return nil, fmt.Errorf("summary placeholder {%s} is not a field name", body)
		}
		if hasMod {
			n, ok := strings.CutPrefix(mod, "trim:")
			v, err := strconv.Atoi(n)
			if !ok || err != nil || v < 1 {
				return nil, fmt.Errorf("summary placeholder {%s}: the only modifier is trim:n", body)
			}
			p.trim = v
		}
		parts = append(parts, p)
		placeholders++
		tpl = tpl[i+j+1:]
	}
	if group != 0 {
		return nil, errors.New("summary has an unclosed [")
	}
	return parts, nil
}

// checkSummary checks a template's placeholders against the input model. Those that aren't input fields are returned as
// computed: only the op knows its targets (Op.problems).
func checkSummary(parts []summaryPart, in *node) (out, computed []string) {
	for _, p := range parts {
		if p.name == "" || p.name == "connection" && in.byName["connection"] == nil {
			continue
		}
		f := in.byName[p.name]
		switch {
		case f == nil && p.trim > MaxSummaryTrim:
			out = append(out, "summary placeholder {"+p.name+"}: trim:n allows at most "+strconv.Itoa(MaxSummaryTrim))
		case f == nil:
			computed = append(computed, p.name)
		case f.tags.sensitive:
			out = append(out, "summary placeholder {"+p.name+"} is a sensitive field")
		case !f.tags.summaryable():
			out = append(out, "summary placeholder {"+p.name+"} is not marked summary-safe")
		case p.trim > MaxSummaryTrim:
			out = append(out, "summary placeholder {"+p.name+"}: trim:n allows at most "+strconv.Itoa(MaxSummaryTrim))
		case f.tags.summaryTrim > 0 && !f.tags.summary && !f.tags.summarySafe && (p.trim == 0 || p.trim > f.tags.summaryTrim):
			out = append(out, "long text {"+p.name+"} appears in a summary only as {"+p.name+"|trim:n} with n ≤ "+strconv.Itoa(f.tags.summaryTrim))
		}
	}
	return out, computed
}

// renderSummary fills the template from the generic input and, for a name that is no input field, the canonical targets, leaving
// out each optional part whose placeholders are all empty.
func renderSummary(parts []summaryPart, in map[string]any, computed []string, targets map[string][]string, connection string) string {
	values := make([]string, len(parts))
	shown := map[int]bool{}
	for i, p := range parts {
		if p.name == "" {
			continue
		}
		var s string
		if v, ok := in[p.name]; ok {
			s = show(v)
		} else if p.name == "connection" {
			s = connection
		} else if slices.Contains(computed, p.name) {
			s = strings.Join(targets[p.name], ", ")
		}
		values[i] = clean(s)
		if values[i] != "" {
			shown[p.group] = true
		}
	}
	var b strings.Builder
	for i, p := range parts {
		if p.group != 0 && !shown[p.group] {
			continue
		}
		if p.name == "" {
			b.WriteString(p.lit)
			continue
		}
		s := values[i]
		if s == "" {
			s = "–"
		}
		limit := maxSummaryValue
		if p.trim > 0 {
			limit = p.trim
		}
		b.WriteString(clip(s, limit))
	}
	return clip(clean(b.String()), maxSummary)
}

// show renders one generic JSON value for a summary or a target.
func show(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			if s := show(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
}
