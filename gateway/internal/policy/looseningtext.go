package policy

import (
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

// looseningTemplates holds, per locale other than English, a template for each reason: a pattern matching the
// English sentence (a category id is one of manifest.Categories or CategorySendAsYou) and the line it becomes. A
// locale added to manifest.Locales adds its list here; TestLocaliseLooseningCoversEveryReason names a reason it
// leaves in English. kelso ships English only, so the map is empty.
var looseningTemplates = map[string][]looseningTemplate{}

// LocaliseLoosening returns the step-up's loosening lines in locale: each line a template matches is translated,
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
