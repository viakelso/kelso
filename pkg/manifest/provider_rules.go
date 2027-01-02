package manifest

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/grant"
)

// Ways a call takes to the service.
const (
	WayAPI  = "api"  // a request to the service's API, with an op or raw
	WayTool = "tool" // a tool of the service's MCP server
)

// ProviderRule is a rule of the service about who may take which way (09 A provider's rule): for calls of Use, from a date
// on, only Way is left. It isn't kelso's and no setting ignores it. The gateway and the broker each apply it by the manifest
// they hold.
type ProviderRule struct {
	Use      string `json:"use"`      // whose calls: grant.UseAgent
	Way      string `json:"way"`      // the one way left to them: WayTool
	From     string `json:"from"`     // from when on (RFC 3339)
	Provider string `json:"provider"` // whose rule it is, as people know them ("Google")
	URL      string `json:"url"`      // where the provider says so
}

// maxRuleURL leaves room for the sentence around it in a refusal (grant.MaxRefusalDetail).
const maxRuleURL = 100

// Since is the time of From; the zero time, at which the rule already holds, if it can't be read.
func (r *ProviderRule) Since() time.Time {
	t, err := time.Parse(time.RFC3339, r.From)
	if err != nil {
		return time.Time{}
	}
	return t
}

// Says is the rule in one sentence for people, with whose it is and where it says so. Printable ASCII, so that a broker's refusal
// can carry it (grant.RefusalDetail).
func (r *ProviderRule) Says() string {
	since := r.Since().UTC().Format(time.DateOnly)
	how := " doesn't let AI agents use its API since " + since + ", only its MCP server"
	if r.Way != WayTool {
		how = " doesn't let AI agents in this way since " + since
	}
	return r.Provider + how + ". This is " + r.Provider + "'s rule (" + r.URL + "), not a setting of kelso"
}

// Forbids returns the provider's rule that keeps calls of use off way at now, nil without one. A use that isn't known counts
// as an agent's.
func (m *Manifest) Forbids(use, way string, now time.Time) *ProviderRule {
	if r := m.WillForbid(use, way); r != nil && !now.Before(r.Since()) {
		return r
	}
	return nil
}

// WillForbid is Forbids whatever the date: also a rule that holds only from a later one.
func (m *Manifest) WillForbid(use, way string) *ProviderRule {
	if use != grant.UseWithoutAgent {
		use = grant.UseAgent
	}
	for i := range m.ProviderRules {
		if r := &m.ProviderRules[i]; r.Use == use && r.Way != way {
			return r
		}
	}
	return nil
}

// ByTool reports whether a call of op for use goes through its tool at now: when it has no other route, or a provider's rule
// leaves only that. With signedIn (the connection holds the sign-in for the tool's server) a rule still to begin is followed
// already, so that people can move over before its date. rule is the one that leaves op no way at all.
func (m *Manifest) ByTool(op Op, use string, now time.Time, signedIn bool) (tool bool, rule *ProviderRule) {
	hasTool, hasAPI := UsesTools(op), HasAPI(op)
	api, viaTool := m.Forbids(use, WayAPI, now), m.Forbids(use, WayTool, now)
	if hasTool && signedIn && m.WillForbid(use, WayTool) == nil && m.WillForbid(use, WayAPI) != nil {
		return true, nil
	}
	switch {
	case hasAPI && api == nil:
		return false, nil
	case hasTool && viaTool == nil:
		return true, nil
	case hasAPI:
		return false, api
	default:
		return true, viaTool
	}
}

// HasAPI reports whether op can go by the service's API.
func HasAPI(op Op) bool {
	return !UsesTools(op) || slices.ContainsFunc(op.Routes, func(rt Route) bool { return rt.Tool == nil })
}

func (l *linter) providerRules() {
	seen := map[string]bool{}
	for i, r := range l.m.ProviderRules {
		at := fmt.Sprintf("provider_rules[%d]", i)
		bad := func(field, format string, a ...any) { l.add(at+"."+field, "provider_rule", format, a...) }
		if r.Use != grant.UseAgent {
			bad("use", "%q: a rule is for %q", r.Use, grant.UseAgent)
		}
		if r.Way != WayTool {
			bad("way", "%q: the way left is %q", r.Way, WayTool)
		} else if len(l.m.MCP) == 0 {
			bad("way", "the connector has no MCP server")
		}
		if seen[r.Use] {
			bad("use", "one rule for each use")
		}
		seen[r.Use] = true
		if _, err := time.Parse(time.RFC3339, r.From); err != nil {
			bad("from", "a time as in RFC 3339")
		}
		if !shortText(r.Provider) {
			bad("provider", "the provider's name: 1 to 40 letters, digits, spaces, '.', '-' or '&'")
		}
		if u, err := url.Parse(r.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || !printable(r.URL) || len(r.URL) > maxRuleURL {
			bad("url", "an https address of at most %d plain characters", maxRuleURL)
		}
	}
}

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(c rune) bool { return c <= ' ' || c > '~' })
}

// shortText reports whether s can stand in a refusal as a name.
func shortText(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != ' ' && c != '.' && c != '-' && c != '&' {
			return false
		}
	}
	return true
}
