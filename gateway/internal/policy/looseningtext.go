package policy

import (
	"fmt"
	"regexp"
	"strings"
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
		{regexp.MustCompile(`^permissions for (.+): (read|write|outward|high_risk|send_as_you|unknown) is looser$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: agents may %s.", m[1], permissionAction(m[2]))
		}},
		{regexp.MustCompile(`^permissions for (.+): unknown requests are looser$`), func(m []string, _ func(string) string) string {
			return fmt.Sprintf("Connection %q: agents may %s.", m[1], permissionAction("unknown"))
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
// keeping its "- " bullet; any other line, and every line in a locale without templates, is returned as it is.
func LocaliseLoosening(locale string, lines []string) []string {
	loc := Locale(locale)
	templates := looseningTemplates[loc]
	if len(templates) == 0 {
		return lines
	}
	cat := func(c string) string { return CategoryName(loc, c) }
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l
		body, bullet := strings.CutPrefix(l, "- ")
		for _, t := range templates {
			if m := t.re.FindStringSubmatch(body); m != nil {
				out[i] = t.text(m, cat)
				if bullet {
					out[i] = "- " + out[i]
				}
				break
			}
		}
	}
	return out
}
