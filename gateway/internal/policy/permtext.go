package policy

import (
	"strconv"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// The settings' words for people, one table per locale (30 Categories, 22 Agent permissions). Op labels come
// from the connectors' message catalogs; these are the categories' and the summary sentence's.

// Locale returns the supported locale a requested one maps to: its language when kelso ships it, else English.
func Locale(requested string) string {
	lang := strings.ToLower(strings.TrimSpace(requested))
	if i := strings.IndexAny(lang, "-_"); i >= 0 {
		lang = lang[:i]
	}
	for _, l := range manifest.Locales {
		if l == lang {
			return l
		}
	}
	return manifest.DefaultLocale
}

type categoryWords struct {
	name, description string
	verb              string // what agents do in it, after "can" ("read", "make changes")
}

var categoryText = map[string]map[string]categoryWords{
	"en": {
		manifest.CategoryRead:     {"Read", "Read and search what the connected accounts can see", "read"},
		manifest.CategoryWrite:    {"Write", "Change things inside a service that reach no new person: label, move, save a draft", "make changes"},
		manifest.CategoryOutward:  {"Outward", "What other people receive or see: send mail and messages, comment, publish", "send and publish"},
		manifest.CategoryHighRisk: {"Risky actions", "Delete, make changes that can't be undone, or give someone access", "take risky actions"},
		CategorySendAsYou:         {"Send as you", "Messages and edits an agent sends as you, from your own chat account (Slack, Mattermost). A bot's account isn't covered: Outward decides for it", "send messages as you"},
	},
}

var permissionText = map[string]map[core.Outcome]string{
	"en": {core.OutcomeAllow: "Allowed", core.OutcomeAsk: "Ask me", core.OutcomeDeny: "Forbidden"},
}

func words(locale string) map[string]categoryWords {
	if w, ok := categoryText[Locale(locale)]; ok {
		return w
	}
	return categoryText[manifest.DefaultLocale]
}

// PermissionName is a permission as the UI shows it in locale.
func PermissionName(locale string, o core.Outcome) string {
	if t, ok := permissionText[Locale(locale)][o]; ok {
		return t
	}
	return string(o)
}

// CategoryName is a category as the UI shows it in locale.
func CategoryName(locale, c string) string {
	if w, ok := words(locale)[c]; ok {
		return w.name
	}
	return c
}

func categoryEntry(locale, c string, o core.Outcome) core.PermissionCategory {
	w := words(locale)[c]
	return core.PermissionCategory{Category: c, Name: w.name, Description: w.description, Permission: o}
}

// permissionsSummary is the settings page's live sentence: what agents do without asking, what they ask before,
// what they can't do, and how many services are set on their own.
func permissionsSummary(locale string, cp CategoryPermissions, ownServices int) string {
	w := words(locale)
	by := map[core.Outcome][]string{}
	for _, c := range manifest.Categories {
		o := cp.Get(c)
		by[o] = append(by[o], w[c].verb)
	}
	var s []string
	if l := by[core.OutcomeAllow]; len(l) > 0 {
		s = append(s, "Agents can "+join(l, "and")+" without asking.")
	}
	if l := by[core.OutcomeAsk]; len(l) > 0 {
		s = append(s, "They ask you before they "+join(l, "or")+".")
	}
	if l := by[core.OutcomeDeny]; len(l) > 0 {
		s = append(s, "They can't "+join(l, "or")+".")
	}
	switch {
	case ownServices == 1:
		s = append(s, "1 service has its own settings.")
	case ownServices > 1:
		s = append(s, strconv.Itoa(ownServices)+" services have their own settings.")
	}
	return strings.Join(s, " ")
}

// join lists items as "a, b and c" with conj.
func join(items []string, conj string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " " + conj + " " + items[len(items)-1]
}
