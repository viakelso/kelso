package policy

import (
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// SettingsNamer names the fields of a permissions section and their values as the settings page does (30 A proposed
// change set: "GitHub, Delete issues: Ask me → Allowed"), for what a change set's permissions item changes: the
// categories and "Send as you" by their names and permissions, an action by its label, the protection against
// steering, who confirms, risky actions in a group, marked actions, unknown requests and tool
// definitions by the page's words; a connection's own field after its name ("github@work · Delete issues"). A field it has
// no words for (patterns, tools, an override's recorded categories) is left to its path. It implements changeset.FieldNamer.
type SettingsNamer struct {
	Locale string
	// Actions are the action labels by connection id and op id; an op without one is named by its id.
	Actions map[string]map[string]string
	// Connections are the connections' shown names by id; one without stays its id.
	Connections map[string]string
}

// settingText is the settings page's words for the fields beside the categories, one table per locale.
type settingText struct {
	steering, steeringOff, steeringAsk string
	confirmBy                          string
	touch, touchEach, touchGroup       string
	// reach has the names of the settings beside the categories (PermissionReach), and reachValues their values' names.
	reach       map[string]string
	reachValues map[string]map[string]string
}

var settingWords = map[string]settingText{
	"en": {
		steering: "Protection against steering", steeringOff: "Off", steeringAsk: "Ask",
		confirmBy: "Who confirms",
		touch:     "Risky actions in a group", touchEach: "One touch each", touchGroup: "Can be approved together",
		reach: map[string]string{"marked": "Actions that reach further than usual (such as a search over everything)", "unknown": "Requests kelso doesn't recognise", "tool_definitions": "A service's own tools",
			"sensitive": "Sign-in codes, links and keys"},
		reachValues: map[string]map[string]string{
			"marked": {MarkedOwnChoice: "Need their own choice", MarkedFollow: "Follow their permission"},
			"unknown": {UnknownDeny: "Forbidden", UnknownReads: "Only reads", UnknownReadsAsk: "Reads, and ask for changes",
				UnknownAllow: "Follow the permissions"},
			"tool_definitions": {ToolDefinitionsPinned: "Only as reviewed", ToolDefinitionsAny: "Without review"},
			"sensitive":        {SensitiveHold: "Held back", SensitiveMark: "Reach the agent, marked"},
		},
	},
}

func (n SettingsNamer) words() settingText {
	if w, ok := settingWords[Locale(n.Locale)]; ok {
		return w
	}
	return settingWords[manifest.DefaultLocale]
}

// Name is a field's name from its keys, "" when it has none.
func (n SettingsNamer) Name(keys []string) string {
	if len(keys) > 2 && keys[0] == "services" {
		if name := n.name(keys[2:], keys[1]); name != "" {
			con := n.Connections[keys[1]]
			if con == "" {
				con = keys[1]
			}
			return con + " · " + name
		}
		return ""
	}
	return n.name(keys, "")
}

// name names a field of the workspace's settings (con "") or of connection con's.
func (n SettingsNamer) name(keys []string, con string) string {
	switch {
	case len(keys) == 1 && (isCategory(keys[0]) || keys[0] == CategorySendAsYou):
		return CategoryName(n.Locale, keys[0])
	case len(keys) == 1 && keys[0] == "steering":
		return n.words().steering
	case len(keys) == 1 && n.words().reach[keys[0]] != "":
		return n.words().reach[keys[0]]
	case len(keys) == 1 && keys[0] == "high_risk_touch" && con == "":
		return n.words().touch
	case len(keys) == 2 && keys[0] == "confirm_by" && isCategory(keys[1]):
		return n.words().confirmBy + ", " + CategoryName(n.Locale, keys[1])
	case len(keys) == 3 && keys[0] == "ops" && keys[2] == "permission" && con != "":
		if label := n.Actions[con][keys[1]]; label != "" {
			return label
		}
		return keys[1]
	}
	return ""
}

// Value is a value of the field with keys as shown, "" to show it as is.
func (n SettingsNamer) Value(keys []string, v string) string {
	if len(keys) > 2 && keys[0] == "services" {
		keys = keys[2:]
	}
	last := keys[len(keys)-1]
	switch {
	case len(keys) == 1 && (isCategory(last) || last == CategorySendAsYou), len(keys) == 3 && keys[0] == "ops" && last == "permission":
		if o := core.Outcome(v); o == core.OutcomeAllow || o == core.OutcomeAsk || o == core.OutcomeDeny {
			return PermissionName(n.Locale, o)
		}
	case len(keys) == 1 && last == "steering":
		switch v {
		case "off":
			return n.words().steeringOff
		case "ask":
			return n.words().steeringAsk
		}
	case len(keys) == 1 && n.words().reach[last] != "":
		return n.words().reachValues[last][v]
	case len(keys) == 1 && last == "high_risk_touch":
		switch v {
		case "each":
			return n.words().touchEach
		case "group":
			return n.words().touchGroup
		}
	}
	return ""
}

func isCategory(c string) bool { return slices.Contains(manifest.Categories, c) }
