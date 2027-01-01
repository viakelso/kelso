package policy

import (
	"fmt"
	"maps"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/screen"
)

// How far the four permissions reach, beside the unknown-requests setting (unknown.go): two settings for the workspace
// or one connection. The strict value of each is the default.

// Marked actions: those a manifest marks explicit (31).
const (
	MarkedOwnChoice = "own_choice" // each needs its own setting or a rule: a category's allow doesn't reach it
	MarkedFollow    = "follow"     // they follow their categories like the others
)

// The definitions a service's own tools may run on (31 Custom MCP servers).
const (
	ToolDefinitionsPinned = "pinned" // a tool is known only on the definition the owner pinned
	// ToolDefinitionsAny: a pattern makes a tool known whatever its definition, and pins decide nothing. Each call is bound
	// to the definition listed right before it and logged with its hash, so what ran is recorded, not checked.
	ToolDefinitionsAny = "any"
)

// What becomes of sign-in codes, sign-in links, sign-in mail and secrets that the content filter recognises in what a
// service returns (10 Sensitive text).
const (
	SensitiveHold = "hold"               // they are taken out, the default
	SensitiveMark = screen.SensitiveMark // they reach the agent, marked; logs and previews still leave them out
)

// shortcutReach is what a shortcut sets the four settings to: Full access the loosest, any other the defaults.
func shortcutReach(name string) core.PermissionReach {
	if name == ShortcutFullAccess {
		return core.PermissionReach{Marked: MarkedFollow, Unknown: UnknownAllow, ToolDefinitions: ToolDefinitionsAny, Sensitive: SensitiveMark}
	}
	return core.PermissionReach{Marked: MarkedOwnChoice, Unknown: UnknownDeny, ToolDefinitions: ToolDefinitionsPinned, Sensitive: SensitiveHold}
}

// fillReach sets those of the four settings that are empty to r's.
func fillReach(r core.PermissionReach, marked, unknown, tools, sensitive *string) {
	*marked, *unknown, *tools = firstSet(*marked, r.Marked), firstSet(*unknown, r.Unknown), firstSet(*tools, r.ToolDefinitions)
	*sensitive = firstSet(*sensitive, r.Sensitive)
}

// checkReach checks the settings of the section at path but unknown (checkUnknown); empty is not set.
func checkReach(path, marked, tools, sensitive string) error {
	switch marked {
	case "", MarkedOwnChoice, MarkedFollow:
	default:
		return perr(fieldPath(path, "marked"), "must be own_choice or follow")
	}
	switch tools {
	case "", ToolDefinitionsPinned, ToolDefinitionsAny:
	default:
		return perr(fieldPath(path, "tool_definitions"), "must be pinned or any")
	}
	switch sensitive {
	case "", SensitiveHold, SensitiveMark:
	default:
		return perr(fieldPath(path, "sensitive"), "must be hold or mark")
	}
	return nil
}

func fieldPath(path, field string) string { return strings.TrimPrefix(path+"."+field, ".") }

// marked is the setting for marked actions on connection label ("" for the workspace's).
func (p *Permissions) marked(label string) string {
	return firstSet(p.Services[label].Marked, p.Marked, MarkedOwnChoice)
}

// toolDefinitions is the setting for tool definitions on connection label ("" for the workspace's).
func (p *Permissions) toolDefinitions(label string) string {
	return firstSet(p.Services[label].ToolDefinitions, p.ToolDefinitions, ToolDefinitionsPinned)
}

// sensitive is the setting for recognised sensitive text on connection label ("" for the workspace's).
func (p *Permissions) sensitive(label string) string {
	return firstSet(p.Services[label].Sensitive, p.Sensitive, SensitiveHold)
}

// reach is what the settings view shows of connection label ("" for the workspace).
func (p *Permissions) reach(label string) core.PermissionReach {
	return core.PermissionReach{Marked: p.marked(label), Unknown: p.unknown(label), ToolDefinitions: p.toolDefinitions(label), Sensitive: p.sensitive(label)}
}

func firstSet(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

const letsSensitiveThrough = "lets sign-in codes, links and keys that kelso recognises reach agents, marked, in files too, and opens a service's own tools that are closed because kelso can't filter them as well"

// reachWideningReasons lists where next's settings but unknown are looser than prev's. A connection prev had no entry for counts
// as strict before.
func reachWideningReasons(pp, np *Permissions, prev *Document, labels []string) []string {
	var out []string
	if np.marked("") == MarkedFollow && pp.marked("") != MarkedFollow {
		out = append(out, "permissions.marked lets actions that reach further than usual, such as a search over everything, follow their categories")
	}
	if np.toolDefinitions("") == ToolDefinitionsAny && pp.toolDefinitions("") != ToolDefinitionsAny {
		out = append(out, "permissions.tool_definitions lets tools run on any definition, reviewed or not")
	}
	if np.sensitive("") == SensitiveMark && pp.sensitive("") != SensitiveMark {
		out = append(out, "permissions.sensitive "+letsSensitiveThrough)
	}
	for _, l := range labels {
		_, existed := prev.Connections[l]
		if np.marked(l) == MarkedFollow && (!existed || pp.marked(l) != MarkedFollow) {
			out = append(out, fmt.Sprintf("permissions for %s: actions that reach further than usual, such as a search over everything, follow their categories", l))
		}
		if np.toolDefinitions(l) == ToolDefinitionsAny && (!existed || pp.toolDefinitions(l) != ToolDefinitionsAny) {
			out = append(out, fmt.Sprintf("permissions for %s: tools run on any definition, reviewed or not", l))
		}
		if np.sensitive(l) == SensitiveMark && (!existed || pp.sensitive(l) != SensitiveMark) {
			out = append(out, fmt.Sprintf("permissions for %s: the setting for sensitive text %s", l, letsSensitiveThrough))
		}
	}
	return out
}

// No rule can say what the strict values say, so a kept one is a rule that matches no call, and by its id stands for the
// strict value of its connection (withKeptReach).
const (
	keptMarked = "marked"
	keptTools  = "tool-definitions"
	keptHold   = "sensitive"
	// keptException stands for no exception: a rule of the workspace that allows unknown requests and has its matchers doesn't
	// count for the connection (setsAside).
	keptException = "exception"
)

// reachOf reports which strict values rule r of an owner's entry stands for.
func reachOf(r Rule) (marked, tools, hold bool) {
	return strings.HasPrefix(r.ID, keptPrefix+keptMarked), strings.HasPrefix(r.ID, keptPrefix+keptTools), strings.HasPrefix(r.ID, keptPrefix+keptHold)
}

// withKeptReach is s with the strict values the kept rules among rules stand for.
func (s ServicePermissions) withKeptReach(rules []Rule) ServicePermissions {
	for _, r := range rules {
		marked, tools, hold := reachOf(r)
		if marked {
			s.Marked = MarkedOwnChoice
		}
		if tools {
			s.ToolDefinitions = ToolDefinitionsPinned
		}
		if hold {
			s.Sensitive = SensitiveHold
		}
	}
	return s
}

// withMarked is p with connection label's setting for marked actions set to v: a copy.
func (p *Permissions) withMarked(label, v string) *Permissions {
	out := *p
	out.Services = maps.Clone(p.Services)
	if out.Services == nil {
		out.Services = map[string]ServicePermissions{}
	}
	s := out.Services[label]
	s.Marked = v
	out.Services[label] = s
	return &out
}
