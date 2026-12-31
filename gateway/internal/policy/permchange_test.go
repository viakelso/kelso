package policy

import "testing"

// The settings page's words name a permissions section's fields and values; a field without words is left to its
// path ("").
func TestSettingsNamer(t *testing.T) {
	n := SettingsNamer{Locale: "en", Actions: map[string]map[string]string{"github": {"github.issue.delete": "Delete issues"}}}
	for _, c := range []struct {
		keys        []string
		value       string
		name, shown string
	}{
		{[]string{"write"}, "allow", "Write", "Allowed"},
		{[]string{"high_risk"}, "deny", "Risky actions", "Forbidden"},
		{[]string{"send_as_you"}, "ask", "Send as you", "Ask me"},
		{[]string{"steering"}, "ask", "Protection against steering", "Ask"},
		{[]string{"high_risk_touch"}, "group", "Risky actions in a group", "Can be approved together"},
		{[]string{"confirm_by", "write"}, `["person","reviewer"]`, "Who confirms, Write", ""},
		{[]string{"services", "github", "outward"}, "ask", "github · Outward", "Ask me"},
		{[]string{"services", "github", "steering"}, "off", "github · Protection against steering", "Off"},
		{[]string{"services", "github", "ops", "github.issue.delete", "permission"}, "allow", "github · Delete issues", "Allowed"},
		{[]string{"services", "github", "ops", "github.repo.archive", "permission"}, "deny", "github · github.repo.archive", "Forbidden"},
		{[]string{"services", "github", "ops", "github.issue.delete", "categories"}, `["write"]`, "", ""},
		{[]string{"services", "github", "unknown"}, "allow", "github · Requests kelso doesn't recognise", "Follow the permissions"},
		{[]string{"unknown"}, "reads", "Requests kelso doesn't recognise", "Only reads"},
		{[]string{"marked"}, "follow", "Actions that reach further than usual (such as a search over everything)", "Follow their permission"},
		{[]string{"services", "github", "tool_definitions"}, "any", "github · A service's own tools", "Without review"},
		{[]string{"sensitive"}, "mark", "Sign-in codes, links and keys", "Reach the agent, marked"},
		{[]string{"services", "github", "tools", "draft_message"}, "sha256:00", "", ""},
		{[]string{"write"}, "sometimes", "Write", ""},
	} {
		if got := n.Name(c.keys); got != c.name {
			t.Errorf("name %v: %q, want %q", c.keys, got, c.name)
		}
		if got := n.Value(c.keys, c.value); got != c.shown {
			t.Errorf("value %v %q: %q, want %q", c.keys, c.value, got, c.shown)
		}
	}
}
