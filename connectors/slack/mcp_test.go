package slack_test

import (
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// TestMCPToolClasses (31 Custom MCP servers): Slack's MCP tools get their category by name. The draft tool is a
// plain write (allowed by default: nothing is sent), sends and schedules are outward (asked by default, and "Send as
// you": the server acts as the person), read and search tools are reads (a tool that would send a draft is a send);
// any other tool is an unknown write. Reads are named exactly: a glob would class a future tool that writes as a read.
func TestMCPToolClasses(t *testing.T) {
	m := loadManifest(t)
	if m.MCP[0].CredentialSlot() != "mcp" || m.MCPSignInSlot() != "mcp" || m.MCP[0].Client != manifest.MCPClientApp || !m.MCPAsPerson() {
		t.Fatalf("mcp %+v", m.MCP)
	}
	cases := map[string][]string{
		"slack_send_message_draft":        {manifest.CategoryWrite},
		"slack_send_message":              {manifest.CategoryOutward},
		"slack_schedule_message":          {manifest.CategoryOutward},
		"slack_send_draft":                {manifest.CategoryOutward}, // a tool that would send a draft is a send
		"slack_read_channel":              {manifest.CategoryRead},
		"slack_read_thread":               {manifest.CategoryRead},
		"slack_search_public_and_private": {manifest.CategoryRead},
		"slack_search_channels":           {manifest.CategoryRead},
		"slack_search_users":              {manifest.CategoryRead},
		"slack_read_canvas":               {manifest.CategoryRead},
		"slack_read_user_profile":         {manifest.CategoryRead},
	}
	for tool, want := range cases {
		c := m.ClassifyTool(tool, nil)
		if got := manifest.OpCategories(c.Kind, c.Risk, c.Effects); c.By != manifest.ByPattern || !slices.Equal(got, want) {
			t.Errorf("%s: %+v, categories %v, want %v", tool, c, got, want)
		}
	}
	// Reads by exact name only: a tool named like one that may write is unknown, never a read.
	for _, tool := range []string{"slack_create_canvas", "slack_add_reaction", "slack_delete_message_draft",
		"slack_read_and_mark_channel", "slack_search_and_replace", "slack_read_channel_x"} {
		if c := m.ClassifyTool(tool, nil); c.By != manifest.ByDefault {
			t.Errorf("%s: %+v, want the protocol default", tool, c)
		}
	}
}

// Raw requests to the methods the draft ops cover are refused over POST (the ops' routes) and over GET (patterns
// naming the ops: Slack takes a method's arguments in the query too), so no scheduled message is made, or deleted,
// outside kelso's keeping.
func TestRawDraftMethodsRefused(t *testing.T) {
	r, err := manifest.NewRouter(loadManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/chat.scheduleMessage", "/chat.deleteScheduledMessage"} {
		for _, method := range []string{"GET", "POST"} {
			if _, err := r.Classify(method, path); !errors.Is(err, manifest.ErrTypedOnly) {
				t.Errorf("raw %s %s: %v", method, path, err)
			}
		}
	}
	// slack.draft.discard looks there too, but a raw request is a read of the list, by every name of it.
	c, err := r.Classify("GET", "/chat.scheduledMessages.list")
	if err != nil || c.Kind != manifest.KindRead || len(c.Effects) != 0 || slices.Contains(c.Ops, "slack.draft.discard@1") ||
		!c.RawAllowed(func(op string) bool { return op == "slack.draft.list@1" }) {
		t.Errorf("raw listing: %+v %v", c, err)
	}
}
