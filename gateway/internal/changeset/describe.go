package changeset

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// sentence is the gateway's one-line summary of a route: Text with {param} for a path value and [field] for a body
// field, then Details in parentheses, each shown only when the body has every field it names.
type sentence struct {
	Text    string
	Details []string
}

var describe = map[string]sentence{
	"POST /v1/admin/policies":                          {Text: "Store and activate a new policy version"},
	"POST /v1/admin/policies/{version}/activate":       {Text: "Activate policy version {version}"},
	"PUT /v1/admin/permissions":                        {Text: "Change what agents may do"},
	"POST /v1/admin/connections":                       {Text: "Create connection [label]", Details: []string{"[connector]", "[scope]", "shortcut [shortcut]"}},
	"POST /v1/admin/connections/{connection}/adopt":    {Text: "Adopt connection {connection}", Details: []string{"shortcut [shortcut]"}},
	"POST /v1/admin/connections/{connection}/rename":   {Text: "Rename connection {connection}", Details: []string{"to [label]"}},
	"POST /v1/admin/connections/{connection}/ceiling":  {Text: "Narrow the ceiling of connection {connection}"},
	"POST /v1/admin/connections/{connection}/disable":  {Text: "Disable connection {connection}"},
	"POST /v1/admin/workspace-settings":                {Text: "Change the workspace settings"},
	"POST /v1/admin/broker-groups":                     {Text: "Create broker group [name]"},
	"POST /v1/admin/broker-groups/{group}/settings":    {Text: "Change the settings of broker group {group}"},
	"POST /v1/admin/broker-groups/{group}/join-tokens": {Text: "Make a join token for broker group {group}"},
	"POST /v1/watches":                                 {Text: "Create a watch", Details: []string{"on [connection]", "[kind]"}},
	"PATCH /v1/watches/{watch}":                        {Text: "Change watch {watch}"},
	"DELETE /v1/watches/{watch}":                       {Text: "Delete watch {watch}"},
	"POST /v1/watches/{watch}/pause":                   {Text: "Pause watch {watch}"},
	"POST /v1/watches/{watch}/resume":                  {Text: "Resume watch {watch}"},
}

// fill replaces [field] in t with the body's values; ok is false when a field is missing.
func fill(t string, fields map[string]json.RawMessage) (string, bool) {
	var b strings.Builder
	for {
		i := strings.IndexByte(t, '[')
		j := strings.IndexByte(t, ']')
		if i < 0 || j < i {
			b.WriteString(t)
			return b.String(), true
		}
		raw, has := fields[t[i+1:j]]
		if !has {
			return "", false
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			s = string(raw)
		}
		b.WriteString(t[:i])
		b.WriteString(shown(s))
		t = t[j+1:]
	}
}

// Describe is the gateway's summary of an item, from its route, path values and body fields; never the proposer's
// words beyond the values themselves.
func Describe(route string, params map[string]string, fields map[string]json.RawMessage) string {
	st, ok := describe[route]
	if !ok {
		return route
	}
	t := st.Text
	out, ok := fill(t, fields)
	if !ok {
		out, _ = fill(strings.TrimSpace(t[:max(strings.IndexByte(t, '['), 0)]), nil)
	}
	// Path values after the fields, so a path value is never read as a [field].
	for k, v := range params {
		out = strings.ReplaceAll(out, "{"+k+"}", shown(v))
	}
	var details []string
	for _, d := range st.Details {
		if s, ok := fill(d, fields); ok {
			details = append(details, s)
		}
	}
	if len(details) > 0 {
		out += " (" + strings.Join(details, ", ") + ")"
	}
	return out
}

// plainValue is a value shown as it is in the gateway's summary: an id, a label, a name, a number.
var plainValue = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// shown is a value the proposer chose as the gateway's summary shows it: as it is when it is plainly a value, else
// quoted and at most 64 characters, so it never reads as the gateway's own words.
func shown(v string) string {
	if plainValue.MatchString(v) {
		return v
	}
	if utf8.RuneCountInString(v) > 64 {
		v = string([]rune(v)[:63]) + "…"
	}
	return strconv.Quote(v)
}
