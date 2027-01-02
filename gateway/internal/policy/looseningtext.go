package policy

import (
	"fmt"
	"regexp"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
)

// The step-up's loosening lines (stepupdetails.go) in the reader's language. The reasons are English sentences
// built from templates (permissionsWideningReasons, wideningReasons, WideningReasons); the step-up summary that is
// logged keeps them in English, and a page in another language shows them translated here. A line no template
// matches stays as it is.

type looseningTemplate struct {
	re *regexp.Regexp
	// text builds the line from the submatches; cat names a category id (read, write, ...) in the locale.
	text func(m []string, cat func(string) string) string
}

// English display words replace configuration paths only after the widening check has
// produced its reasons. Unknown lines stay whole so a new reason cannot disappear.
var looseningTemplates = map[string][]looseningTemplate{
	"en": {
		{regexp.MustCompile(`^permissions\.(read|write|outward|high_risk|send_as_you|unknown) is looser$`), func(m []string, _ func(string) string) string { return "Agents may " + permissionAction(m[1]) + "." }},
		{regexp.MustCompile(`^permissions\.confirm_by\.(read|write|outward|high_risk) adds reviewers$`), func(m []string, _ func(string) string) string {
			return "Reviewer agents may now confirm " + permissionSubject(m[1]) + "."
		}},
		{regexp.MustCompile(`^permissions\.high_risk_touch allows high-risk requests in a group$`), func(_ []string, _ func(string) string) string {
			return "One confirmation may cover a group of risky actions."
		}},
		{regexp.MustCompile(`^permissions\.steering turns the protection against steering off$`), func(_ []string, _ func(string) string) string {
			return "Protection against instructions found in service content is turned off."
		}},
		{regexp.MustCompile(`^permissions\.marked lets actions (.+)$`), func(m []string, _ func(string) string) string {
			return "Actions " + m[1] + "."
		}},
		{regexp.MustCompile(`^permissions\.tool_definitions lets tools (.+)$`), func(m []string, _ func(string) string) string { return "Tools may " + m[1] + "." }},
		{regexp.MustCompile(`^permissions\.sensitive (.+)$`), func(m []string, _ func(string) string) string { return "Sensitive text: " + m[1] + "." }},
		{regexp.MustCompile(`^permissions for (.+): (read|write|outward|high_risk|send_as_you|unknown) is looser(?:, from (\w+) to (\w+))?$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: agents may %s%s.", m[1], permissionAction(m[2]), stepWords(m[3], m[4], func(v string) string { return permissionName(core.Outcome(v)) }))
		}},
		{regexp.MustCompile(`^permissions for (.+): unknown requests are looser(?:, from (\w+) to (\w+))?$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: agents may %s%s.", m[1], permissionAction("unknown"), stepWords(m[2], m[3], unknownName))
		}},
		{regexp.MustCompile(`^permissions for (.+): reviewers may confirm (read|write|outward|high_risk)$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: reviewer agents may now confirm %s.", m[1], permissionSubject(m[2]))
		}},
		{regexp.MustCompile(`^permissions for (.+): the protection against steering is off$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: protection against instructions found in service content is turned off.", m[1])
		}},
		{regexp.MustCompile(`^permissions for (.+): (actions that reach further than usual, .+)$`), func(m []string, _ func(string) string) string { return fmt.Sprintf("Connection %q: %s.", m[1], m[2]) }},
		{regexp.MustCompile(`^permissions for (.+): tools (run on any definition, reviewed or not)$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: tools may %s.", m[1], m[2])
		}},
		{regexp.MustCompile(`^permissions for (.+): the setting for sensitive text (.+)$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: sensitive text: %s.", m[1], m[2])
		}},
		{regexp.MustCompile(`^permissions for (.+): the override of (.+) was removed$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: the separate permission for action %q is removed.", m[1], m[2])
		}},
		{regexp.MustCompile(`^permissions for (.+): the override of (.+) is looser$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: action %q has a less restrictive permission.", m[1], m[2])
		}},
		{regexp.MustCompile(`^permissions for (.+): (.+) is allowed$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: action %q is allowed without asking.", m[1], m[2])
		}},
		{regexp.MustCompile(`^permissions for (.+): pattern (.+) no longer classifies requests$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: pattern %q no longer classifies requests.", m[1], m[2])
		}},
		{regexp.MustCompile(`^permissions for (.+): pattern (.+) classifies requests$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: pattern %q now classifies requests.", m[1], m[2])
		}},
		{regexp.MustCompile(`^permissions for (.+): tool (.+) is pinned$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: tool %q is trusted on its pinned definition.", m[1], m[2])
		}},
	},
}

// stepWords is how far a setting loosens (ownStep), in the words of the settings page; empty without a step.
func stepWords(from, to string, name func(string) string) string {
	if from == "" {
		return ""
	}
	return fmt.Sprintf(" (%s → %s)", name(from), name(to))
}

// unknownName is an unknown-requests setting as the UI shows it in English.
func unknownName(v string) string {
	switch v {
	case UnknownDeny:
		return "Refused"
	case UnknownReads:
		return "Reads only"
	case UnknownReadsAsk:
		return "Reads; changes ask me"
	case UnknownAllow:
		return "Follow the categories"
	}
	return v
}

func permissionAction(category string) string {
	switch category {
	case "read":
		return "read and search more"
	case "write":
		return "make more changes inside a service"
	case "outward":
		return "send and publish more"
	case "high_risk":
		return "take more risky actions"
	case "send_as_you":
		return "send more messages as you"
	case "unknown":
		return "make more requests kelso cannot classify"
	default:
		return "do more in category " + fmt.Sprintf("%q", category)
	}
}

func permissionSubject(category string) string {
	switch category {
	case "read":
		return "reading and searching"
	case "write":
		return "changes inside a service"
	case "outward":
		return "messages and publishing"
	case "high_risk":
		return "risky actions"
	default:
		return fmt.Sprintf("category %q", category)
	}
}

// LocaliseLoosening returns the step-up's loosening lines in locale: each line a template matches gets display words,
// keeping its "- " bullet; any other line, and every line in a locale without templates, is returned as it is. A
// connection that loosens as the whole workspace does is named in the workspace's line instead of in one of its own; one
// that goes another way (ownStep) keeps its line, which says from what to what.
func LocaliseLoosening(locale string, lines []string) []string {
	loc := Locale(locale)
	templates := looseningTemplates[loc]
	if len(templates) == 0 {
		return lines
	}
	cat := func(c string) string { return CategoryName(loc, c) }
	workspace := map[string]bool{} // what loosens for the whole workspace
	named := map[string][]string{} // and the connections it holds for
	for _, l := range lines {
		if what, conn := loosened(l); what != "" && conn == "" {
			workspace[what] = true
		}
	}
	for _, l := range lines {
		if what, conn := loosened(l); conn != "" && workspace[what] {
			named[what] = append(named[what], fmt.Sprintf("%q", conn))
		}
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		what, conn := loosened(l)
		if conn != "" && workspace[what] {
			continue
		}
		shown := l
		body, bullet := strings.CutPrefix(l, "- ")
		for _, t := range templates {
			if m := t.re.FindStringSubmatch(body); m != nil {
				shown = t.text(m, cat)
				if bullet {
					shown = "- " + shown
				}
				break
			}
		}
		if conns := named[what]; what != "" && len(conns) > 0 {
			shown += " Connections this changes: " + strings.Join(conns, ", ") + "."
			delete(named, what)
		}
		out = append(out, shown)
	}
	return out
}

// sameLoosening are the reasons that come in two forms, one for the workspace and one for a connection: the last
// submatch of each pair is what both must agree on, when there is one.
var sameLoosening = []struct {
	what                  string
	workspace, connection *regexp.Regexp
}{
	{"category", regexp.MustCompile(`^permissions\.(read|write|outward|high_risk|send_as_you) is looser$`), regexp.MustCompile(`^permissions for (.+): (read|write|outward|high_risk|send_as_you) is looser$`)},
	{"unknown", regexp.MustCompile(`^permissions\.unknown is looser$`), regexp.MustCompile(`^permissions for (.+): unknown requests are looser$`)},
	{"reviewers", regexp.MustCompile(`^permissions\.confirm_by\.(read|write|outward|high_risk) adds reviewers$`), regexp.MustCompile(`^permissions for (.+): reviewers may confirm (read|write|outward|high_risk)$`)},
	{"steering", regexp.MustCompile(`^permissions\.steering turns the protection against steering off$`), regexp.MustCompile(`^permissions for (.+): the protection against steering is off$`)},
	{"marked", regexp.MustCompile(`^permissions\.marked lets actions (that reach further than usual, .+)$`), regexp.MustCompile(`^permissions for (.+): actions (that reach further than usual, .+)$`)},
	{"tools", regexp.MustCompile(`^permissions\.tool_definitions lets tools (.+)$`), regexp.MustCompile(`^permissions for (.+): tools (run on any definition, reviewed or not)$`)},
	{"sensitive", regexp.MustCompile(`^permissions\.sensitive (.+)$`), regexp.MustCompile(`^permissions for (.+): the setting for sensitive text (.+)$`)},
}

// loosened reads what a line loosens, and for which connection ("" for the whole workspace); what is empty for a line
// that has no such pair.
func loosened(line string) (what, conn string) {
	body := strings.TrimPrefix(line, "- ")
	for _, s := range sameLoosening {
		if m := s.workspace.FindStringSubmatch(body); m != nil {
			return s.what + " " + strings.Join(m[1:], ""), ""
		}
		if m := s.connection.FindStringSubmatch(body); m != nil {
			return s.what + " " + strings.Join(m[2:], ""), m[1]
		}
	}
	return "", ""
}
