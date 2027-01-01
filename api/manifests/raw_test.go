package manifests_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// Raw tiers of the first-party manifests (31 Classify): per connector, what a raw request is classified as,
// by the router as the gateway runs it and by the bound router as the broker runs it on the full URL, and what
// never leaves the raw tier's bases.

type rawCase struct {
	method, path string
	by, kind     string // manifest.ByOp, ByPattern, ByDefault; KindRead, KindWrite
	op           string // the class's first op or pattern id, when known
	url          string // the full URL the request goes to, when the case checks it
}

type rawRefusal struct {
	method, path string
	err          error
}

func loadRaw(t *testing.T, id string, config map[string]string) (*manifest.Manifest, *manifest.Router, *manifest.Bound) {
	t.Helper()
	e, err := manifests.Get(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	var m manifest.Manifest
	if err := json.Unmarshal(e.JSON, &m); err != nil {
		t.Fatal(err)
	}
	if fs := manifest.Lint(m); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
	r, err := manifest.NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Bind(config)
	if err != nil {
		t.Fatal(err)
	}
	return &m, r, b
}

func checkRaw(t *testing.T, r *manifest.Router, b *manifest.Bound, cases []rawCase) {
	t.Helper()
	for _, c := range cases {
		got, err := r.Classify(c.method, c.path)
		if err != nil {
			t.Errorf("%s %s: %v", c.method, c.path, err)
			continue
		}
		id := ""
		if len(got.Ops) > 0 {
			id = got.Ops[0]
		}
		if got.By != c.by || got.Kind != c.kind || c.op != "" && id != c.op {
			t.Errorf("%s %s = %s %s %q, want %s %s %q", c.method, c.path, got.By, got.Kind, id, c.by, c.kind, c.op)
		}
		u, err := b.RawURL(c.path, "")
		if err != nil {
			t.Errorf("RawURL(%s): %v", c.path, err)
			continue
		}
		if c.url != "" && u.String() != c.url {
			t.Errorf("RawURL(%s) = %s, want %s", c.path, u, c.url)
		}
		// The broker classifies the full URL the same way.
		bc, err := b.Classify(c.method, u)
		if err != nil || bc.By != got.By || bc.Kind != got.Kind || len(bc.Ops) != len(got.Ops) {
			t.Errorf("broker: %s %s = %+v, %v; the gateway's %+v", c.method, u, bc, err, got)
		}
	}
}

func checkRefused(t *testing.T, r *manifest.Router, b *manifest.Bound, cases []rawRefusal, foreign []string) {
	t.Helper()
	for _, c := range cases {
		if _, err := r.Classify(c.method, c.path); !errors.Is(err, c.err) {
			t.Errorf("%s %s: %v, want %v", c.method, c.path, err, c.err)
		}
		if _, err := b.RawURL(c.path, ""); err == nil && !errors.Is(c.err, manifest.ErrGraphQLPath) &&
			!errors.Is(c.err, manifest.ErrTypedOnly) {
			t.Errorf("RawURL(%s) built a URL", c.path)
		}
	}
	// Host escape: a URL under no raw base (another host, another root of the same host) is never a raw request.
	for _, s := range foreign {
		u, err := netguard.ParseURL(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.Classify("GET", u); err == nil {
			t.Errorf("broker classified %s as a raw request", s)
		}
	}
}

// Shared refusals: paths that try to leave the raw base.
var escapes = []rawRefusal{
	{"GET", "/https:/evil.example/x", manifest.ErrBadPath},
	{"GET", "/../x", manifest.ErrBadPath},
	{"GET", "//evil.example/x", manifest.ErrBadPath},
	{"GET", "/a/%2e%2e/x", manifest.ErrBadPath},
}

func TestRawSlack(t *testing.T) {
	_, r, b := loadRaw(t, "slack", nil)
	checkRaw(t, r, b, []rawCase{
		{"GET", "/conversations.history", manifest.ByOp, manifest.KindRead, "slack.dm.message.list@1", "https://slack.com/api/conversations.history"},
		{"POST", "/conversations.history", manifest.ByPattern, manifest.KindRead, "slack.read.conversations_history", ""},
		{"POST", "/users.lookupByEmail", manifest.ByPattern, manifest.KindRead, "slack.read.users_lookup_by_email", ""},
		{"GET", "/search.files", manifest.ByPattern, manifest.KindRead, "slack.read.search_files", ""},
		{"POST", "/chat.postMessage", manifest.ByOp, manifest.KindWrite, "slack.dm.message.post@1", ""},
		{"POST", "/chat.delete", manifest.ByPattern, manifest.KindWrite, "slack.write.chat_delete", ""},
		{"POST", "/chat.postEphemeral", manifest.ByPattern, manifest.KindWrite, "slack.write.chat_post_ephemeral", ""},
		// RPC style: a GET is a write unless an op or a pattern names it.
		{"GET", "/chat.postMessage", manifest.ByDefault, manifest.KindWrite, "", ""},
		{"GET", "/conversations.archive", manifest.ByDefault, manifest.KindWrite, "", ""},
		{"POST", "/files.sharedPublicURL", manifest.ByDefault, manifest.KindWrite, "", ""},
		{"POST", "/users.profile.set", manifest.ByDefault, manifest.KindWrite, "", ""},
	})
	checkRefused(t, r, b, append([]rawRefusal{
		{"POST", "/auth.revoke", manifest.ErrOutsideRaw},
		{"POST", "/admin.users.remove", manifest.ErrOutsideRaw},
		{"POST", "/apps.connections.open", manifest.ErrOutsideRaw},
		{"POST", "/oauth.v2.access", manifest.ErrOutsideRaw},
	}, escapes...), []string{"https://files.slack.com/files-pri/T1-F1/download/x", "https://slack.com/conversations.list",
		"https://wss-primary.slack.com/link/"})
}

func TestRawMattermost(t *testing.T) {
	_, r, b := loadRaw(t, "mattermost", map[string]string{"host": "chat.example.com"})
	checkRaw(t, r, b, []rawCase{
		{"GET", "/posts/p1/thread", manifest.ByOp, manifest.KindRead, "mattermost.thread.get@1", "https://chat.example.com/api/v4/posts/p1/thread"},
		{"POST", "/users/ids", manifest.ByOp, manifest.KindRead, "mattermost.user.list@1", ""},
		{"POST", "/posts", manifest.ByOp, manifest.KindWrite, "", ""},
		{"GET", "/users/me/preferences", manifest.ByDefault, manifest.KindRead, "", ""},
		{"POST", "/teams/t1/posts/search", manifest.ByPattern, manifest.KindRead, "mattermost.read.posts_search", ""},
		{"POST", "/users/usernames", manifest.ByPattern, manifest.KindRead, "mattermost.read.users_usernames", ""},
		{"DELETE", "/posts/p1", manifest.ByPattern, manifest.KindWrite, "mattermost.write.post_delete", ""},
		{"POST", "/users/u1/tokens", manifest.ByDefault, manifest.KindWrite, "", ""},
		{"PUT", "/channels/c1/patch", manifest.ByDefault, manifest.KindWrite, "", ""},
	})
	checkRefused(t, r, b, append([]rawRefusal{
		{"GET", "/websocket", manifest.ErrOutsideRaw},
		{"PUT", "/config", manifest.ErrOutsideRaw},
		{"POST", "/hooks/incoming", manifest.ErrOutsideRaw},
		{"GET", "/usersx", manifest.ErrOutsideRaw},
	}, escapes...), []string{"https://chat.example.com/plugins/x", "https://other.example.com/api/v4/users/me",
		"https://chat.example.com/api/v3/users/me"})
}

func TestRawNotion(t *testing.T) {
	_, r, b := loadRaw(t, "notion", nil)
	checkRaw(t, r, b, []rawCase{
		{"POST", "/search", manifest.ByOp, manifest.KindRead, "", "https://api.notion.com/v1/search"},
		{"POST", "/databases/d1/query", manifest.ByOp, manifest.KindRead, "notion.database.query@1", ""},
		{"GET", "/users", manifest.ByDefault, manifest.KindRead, "", ""},
		{"GET", "/pages/p1/properties/title", manifest.ByDefault, manifest.KindRead, "", ""},
		{"PATCH", "/pages/p1", manifest.ByOp, manifest.KindWrite, "notion.page.status.update@1", ""},
		{"POST", "/pages", manifest.ByPattern, manifest.KindWrite, "notion.write.page_create", ""},
		{"DELETE", "/blocks/b1", manifest.ByPattern, manifest.KindWrite, "notion.write.block_delete", ""},
		{"POST", "/comments", manifest.ByOp, manifest.KindWrite, "notion.comment.create@1", ""},
		{"POST", "/blocks/b1/children", manifest.ByDefault, manifest.KindWrite, "", ""},
	})
	checkRefused(t, r, b, append([]rawRefusal{
		{"POST", "/oauth/token", manifest.ErrOutsideRaw},
		{"GET", "/data_sources/x", manifest.ErrOutsideRaw},
	}, escapes...), []string{"https://api.notion.com/v2/pages/x", "https://prod-files-secure.s3.us-west-2.amazonaws.com/a/b/c"})
}

func TestRawTelegram(t *testing.T) {
	_, r, b := loadRaw(t, "telegram", nil)
	checkRaw(t, r, b, []rawCase{
		// The token goes into the path at the broker only: the URL a grant names has none.
		{"GET", "/getMe", manifest.ByOp, manifest.KindRead, "telegram.bot.get@1", "https://api.telegram.org/getMe"},
		{"POST", "/getMe", manifest.ByPattern, manifest.KindRead, "telegram.read.get_me", ""},
		{"GET", "/getChatMemberCount", manifest.ByPattern, manifest.KindRead, "telegram.read.get_chat_member_count", ""},
		{"POST", "/sendMessage", manifest.ByOp, manifest.KindWrite, "", ""},
		{"GET", "/sendMessage", manifest.ByPattern, manifest.KindWrite, "telegram.write.send_message", ""},
		{"POST", "/sendPhoto", manifest.ByPattern, manifest.KindWrite, "telegram.write.send_photo", ""},
		{"POST", "/deleteMessage", manifest.ByPattern, manifest.KindWrite, "telegram.write.delete_message", ""},
		// RPC style: a GET of a method no pattern names is an unknown write.
		{"GET", "/banChatMember", manifest.ByDefault, manifest.KindWrite, "", ""},
		{"GET", "/exportChatInviteLink", manifest.ByDefault, manifest.KindWrite, "", ""},
	})
	// 1.7.1: a method is classified by what it shows other people, whichever verb carries it. A reaction, a callback
	// query's answer, an inline query's answer, a pin and a chat's title are outward; the typing status and an
	// unpin aren't.
	for _, c := range []struct {
		method, path string
		risk         int
		outward      bool
	}{
		{"POST", "/setMessageReaction", 2, true}, // the typed telegram.message.react's route
		{"GET", "/setMessageReaction", 2, true},
		{"POST", "/answerCallbackQuery", 2, true},
		{"GET", "/answerCallbackQuery", 2, true},
		{"POST", "/answerInlineQuery", 3, true},
		{"POST", "/pinChatMessage", 3, true},
		{"POST", "/setChatTitle", 3, true},
		{"POST", "/setChatDescription", 3, true},
		{"POST", "/createForumTopic", 3, true},
		{"POST", "/editForumTopic", 3, true},
		{"POST", "/sendChatAction", 1, false},
		{"POST", "/unpinChatMessage", 2, false},
	} {
		got, err := r.Classify(c.method, c.path)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.path, err)
		}
		if got.Kind != manifest.KindWrite || got.Risk != c.risk || slices.Contains(got.Effects, manifest.EffectOutward) != c.outward {
			t.Errorf("%s %s = %s risk %d %v, want risk %d outward %v", c.method, c.path, got.Kind, got.Risk, got.Effects, c.risk, c.outward)
		}
	}
	checkRefused(t, r, b, append([]rawRefusal{
		{"GET", "/getUpdates", manifest.ErrOutsideRaw},
		{"POST", "/setWebhook", manifest.ErrOutsideRaw},
		{"POST", "/logOut", manifest.ErrOutsideRaw},
		{"GET", "/file/bot1/documents/x.pdf", manifest.ErrOutsideRaw},
		{"GET", "/getMeX", manifest.ErrOutsideRaw},
	}, escapes...), []string{"https://api.telegram.org/file/documents/x", "https://telegram.org/getMe"})
}

func TestRawJiraConfluence(t *testing.T) {
	_, r, b := loadRaw(t, "atlassian", map[string]string{"host": "acme.atlassian.net"})
	checkRaw(t, r, b, []rawCase{
		// Op routes classify API 2 below the site's root.
		{"GET", "/rest/api/2/issue/10001", manifest.ByOp, manifest.KindRead, "", "https://acme.atlassian.net/rest/api/2/issue/10001"},
		{"POST", "/rest/api/2/issue/10001/comment", manifest.ByOp, manifest.KindWrite, "atlassian.jira.issue.comment.create@1", ""},
		{"PUT", "/rest/api/2/issue/10001", manifest.ByOp, manifest.KindWrite, "atlassian.jira.issue.labels.update@1", ""},
		{"POST", "/rest/api/2/issue", manifest.ByOp, manifest.KindWrite, "atlassian.jira.issue.create@1", ""},
		// API 3 takes the ops' classes from patterns.
		{"POST", "/rest/api/3/issue/10001/comment", manifest.ByPattern, manifest.KindWrite, "atlassian.jira.write.v3_comment", ""},
		{"POST", "/rest/api/3/search/jql", manifest.ByPattern, manifest.KindRead, "atlassian.jira.read.v3_search_jql", ""},
		{"POST", "/rest/api/2/search", manifest.ByPattern, manifest.KindRead, "atlassian.jira.read.v2_search", ""},
		{"GET", "/rest/api/3/issue/10001", manifest.ByDefault, manifest.KindRead, "", ""},
		{"DELETE", "/rest/api/3/issue/10001", manifest.ByPattern, manifest.KindWrite, "atlassian.jira.write.v3_issue_delete", ""},
		{"POST", "/rest/api/3/issue", manifest.ByPattern, manifest.KindWrite, "atlassian.jira.write.v3_issue_create", ""},
		{"POST", "/rest/api/3/issueLink", manifest.ByDefault, manifest.KindWrite, "", ""},
		{"GET", "/rest/agile/1.0/board/1/sprint", manifest.ByDefault, manifest.KindRead, "", "https://acme.atlassian.net/rest/agile/1.0/board/1/sprint"},
		// Confluence on the same site: its op routes classify v2 pages and comments and v1 search.
		{"GET", "/wiki/api/v2/pages/123", manifest.ByOp, manifest.KindRead, "", "https://acme.atlassian.net/wiki/api/v2/pages/123"},
		{"GET", "/wiki/rest/api/search", manifest.ByDefault, manifest.KindRead, "", ""},
		{"POST", "/wiki/api/v2/pages", manifest.ByOp, manifest.KindWrite, "atlassian.confluence.page.create@1", ""},
		{"PUT", "/wiki/api/v2/pages/123", manifest.ByOp, manifest.KindWrite, "atlassian.confluence.page.update@1", ""},
		{"POST", "/wiki/api/v2/footer-comments", manifest.ByOp, manifest.KindWrite, "atlassian.confluence.page.comment.create@1", ""},
		{"GET", "/wiki/rest/api/content/search", manifest.ByOp, manifest.KindRead, "", ""},
		{"DELETE", "/wiki/api/v2/pages/123", manifest.ByPattern, manifest.KindWrite, "atlassian.confluence.write.page_delete", ""},
		{"POST", "/wiki/rest/api/content/123/restriction", manifest.ByDefault, manifest.KindWrite, "", ""},
		// v1 forms of the typed writes carry the ops' classes (as Jira's API 3 patterns do); a v1 delete is destructive.
		{"POST", "/wiki/rest/api/content", manifest.ByPattern, manifest.KindWrite, "atlassian.confluence.write.v1_content_create", ""},
		{"PUT", "/wiki/rest/api/content/123", manifest.ByPattern, manifest.KindWrite, "atlassian.confluence.write.v1_content_update", ""},
		{"DELETE", "/wiki/rest/api/content/123", manifest.ByPattern, manifest.KindWrite, "atlassian.confluence.write.v1_content_delete", ""},
		{"PUT", "/wiki/rest/api/content/123/child/attachment", manifest.ByPattern, manifest.KindWrite, "atlassian.confluence.write.v1_attachment_replace", ""},
		{"POST", "/wiki/rest/api/content/123/child/attachment/att456/data", manifest.ByPattern, manifest.KindWrite, "atlassian.confluence.write.v1_attachment_data", ""},
		{"POST", "/wiki/rest/api/content/123/child/attachment", manifest.ByOp, manifest.KindWrite, "atlassian.confluence.attachment.upload@1", ""},
	})
	checkRefused(t, r, b, append([]rawRefusal{
		{"GET", "/rest/api/latest/issue/1", manifest.ErrOutsideRaw},
		{"GET", "/secure/attachment/1/x", manifest.ErrOutsideRaw},
		{"GET", "/wiki/download/attachments/1/x", manifest.ErrOutsideRaw},
		{"POST", "/rest/auth/1/session", manifest.ErrOutsideRaw},
		{"GET", "/issue/1", manifest.ErrOutsideRaw},
	}, escapes...), []string{"https://api.media.atlassian.com/file/x", "https://other.atlassian.net/rest/api/2/myself",
		"https://acme.atlassian.net/plugins/servlet/x"})
	// The raw tier's fence entries are no roots for typed calls: an op route matches under /rest/api/2/ only.
	for _, u := range []string{"https://acme.atlassian.net/wiki/rest/api/myself", "https://acme.atlassian.net/rest/api/3/myself"} {
		if _, err := b.MatchOp("atlassian.jira.user.get@1", "GET", mustParse(t, u)); err == nil {
			t.Errorf("typed call matched under %s", u)
		}
	}
}

func mustParse(t *testing.T, s string) netguard.Target {
	t.Helper()
	u, err := netguard.ParseURL(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRawGitLab(t *testing.T) {
	m, r, b := loadRaw(t, "gitlab", map[string]string{"host": "gitlab.example.com"})
	checkRaw(t, r, b, []rawCase{
		{"GET", "/projects/42/issues/7", manifest.ByOp, manifest.KindRead, "gitlab.issue.get@1", "https://gitlab.example.com/api/v4/projects/42/issues/7"},
		{"POST", "/projects/42/issues/7/notes", manifest.ByOp, manifest.KindWrite, "gitlab.issue.note.create@1", ""},
		{"GET", "/projects/42/pipelines", manifest.ByDefault, manifest.KindRead, "", ""},
		{"GET", "/user", manifest.ByOp, manifest.KindRead, "gitlab.user.get@1", ""},
		// Reads that answer secrets are high-risk writes.
		{"GET", "/projects/42/variables", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.project_variables", ""},
		{"GET", "/projects/42/variables/TOKEN", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.project_variables", ""},
		{"HEAD", "/groups/7/variables", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.group_variables", ""},
		{"GET", "/projects/42/triggers", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.project_triggers", ""},
		// Another spelling of a secret read is the same write.
		{"GET", "/projects/42/Variables/", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.project_variables", ""},
		// GitLab's API (Grape) also answers a collection with a ".json" suffix.
		{"GET", "/projects/42/variables.json", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.project_variables_json", ""},
		{"GET", "/groups/7/variables.json", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.group_variables_json", ""},
		{"GET", "/projects/42/triggers.json", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.project_triggers_json", ""},
		// A pipeline schedule and a pipeline answer their variables' values; a secure file is a signing key or
		// a certificate.
		{"GET", "/projects/42/pipeline_schedules/3", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.pipeline_schedule", ""},
		{"GET", "/projects/42/pipeline_schedules/3.json", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.pipeline_schedule", ""},
		{"GET", "/projects/42/pipelines/9/variables", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.pipeline_variables", ""},
		{"GET", "/projects/42/pipelines/9/variables.json", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.pipeline_variables_json", ""},
		{"GET", "/projects/42/secure_files/5/download", manifest.ByPattern, manifest.KindWrite, "gitlab.secret.secure_file", ""},
		{"GET", "/projects/42/secure_files", manifest.ByDefault, manifest.KindRead, "", ""},
		{"GET", "/projects/42/pipeline_schedules", manifest.ByDefault, manifest.KindRead, "", ""},
		{"POST", "/markdown", manifest.ByPattern, manifest.KindRead, "gitlab.read.markdown", ""},
		{"POST", "/projects/42/issues", manifest.ByOp, manifest.KindWrite, "gitlab.issue.create@1", ""},
		{"DELETE", "/projects/42", manifest.ByPattern, manifest.KindWrite, "gitlab.write.project_delete", ""},
		{"POST", "/projects/42/repository/tags", manifest.ByDefault, manifest.KindWrite, "", ""},
	})
	checkRefused(t, r, b, append([]rawRefusal{
		{"PUT", "/projects/42/merge_requests/7/merge", manifest.ErrTypedOnly},
		{"GET", "/admin/clusters", manifest.ErrOutsideRaw},
		{"POST", "/runners", manifest.ErrOutsideRaw},
		{"GET", "/projects/group%2Fname", manifest.ErrBadPath},
	}, escapes...), []string{"https://gitlab.example.com/api/graphql", "https://gitlab.example.com/-/profile",
		"https://gitlab.com/api/v4/projects/1"})
	u, err := b.GraphQLURL()
	if err != nil || u.String() != "https://gitlab.example.com/api/graphql" {
		t.Errorf("GraphQL URL = %s, %v", u, err)
	}
	checkPins(t, m, map[string]string{
		"gitlab.graphql.current_user":            "query CurrentUser { currentUser { id username name } }",
		"gitlab.graphql.assigned_merge_requests": "query AssignedMergeRequests { currentUser { assignedMergeRequests(state: opened, first: 50) { nodes { iid title webUrl updatedAt project { fullPath } } } } }",
		"gitlab.graphql.review_requests":         "query ReviewRequests { currentUser { reviewRequestedMergeRequests(state: opened, first: 50) { nodes { iid title webUrl updatedAt project { fullPath } } } } }",
		"gitlab.graphql.todos":                   "query Todos { currentUser { todos(state: pending, first: 50) { nodes { id action targetType body createdAt } } } }",
	})
	checkMutations(t, m, map[string]string{
		"destroyNote":        "gitlab.mutation.destroy",
		"createNote":         "gitlab.mutation.note",
		"createIssue":        "gitlab.mutation.issue_create",
		"issueSetAssignees":  "gitlab.mutation.issue",
		"todoMarkDone":       "gitlab.mutation.todo",
		"mergeRequestAccept": "",
	})
	// A repository file and a blob come back base64: the content filter reads them decoded. A wiki page's content
	// is plain text, which an encoded key would withhold as undecodable.
	enc := manifest.EncodedField{Key: "content", Encoding: manifest.EncodingBase64}
	for _, p := range []string{"/projects/42/repository/files/README.md", "/projects/42/repository/blobs/abc123"} {
		if c := m.Raw.ContentFor("GET", p); c == nil || !slices.Contains(c.Encoded, enc) {
			t.Errorf("content of %s: %+v", p, c)
		}
	}
	if c := m.Raw.ContentFor("GET", "/projects/42/wikis/home"); c != nil {
		t.Errorf("a wiki page's content is declared encoded: %+v", c)
	}
}

// checkPins checks that each pinned query's text is pinned under its id (the texts docs/design/09 lists) and that
// the request a caller sends with it is the pinned read.
func checkPins(t *testing.T, m *manifest.Manifest, texts map[string]string) {
	t.Helper()
	if len(m.GraphQL.Queries) != len(texts) {
		t.Errorf("%d pinned queries, %d texts", len(m.GraphQL.Queries), len(texts))
	}
	for id, q := range texts {
		body, _ := json.Marshal(map[string]string{"query": q})
		pin, ok := m.PinnedQuery("application/json", "", "", body)
		if !ok || pin.ID != id {
			t.Errorf("%s: pinned as %q, %v", id, pin.ID, ok)
		}
	}
}

// checkMutations checks which pattern classifies a mutation with one root ("" for none: an unknown write).
func checkMutations(t *testing.T, m *manifest.Manifest, want map[string]string) {
	t.Helper()
	for root, id := range want {
		got := ""
		for _, p := range m.Patterns {
			if p.MatchGraphQL(manifest.GraphQLMutation, []string{root}) {
				got = p.ID
				if p.As.Kind != manifest.KindWrite {
					t.Errorf("%s: pattern %s is no write", root, p.ID)
				}
				break
			}
		}
		if got != id {
			t.Errorf("mutation %s: pattern %q, want %q", root, got, id)
		}
	}
}

func TestRawLinear(t *testing.T) {
	m, r, b := loadRaw(t, "linear", nil)
	// GraphQL only: no raw HTTP tier.
	if _, err := r.Classify("GET", "/graphql"); !errors.Is(err, manifest.ErrRawDisabled) {
		t.Errorf("raw HTTP: %v", err)
	}
	if u, err := b.GraphQLURL(); err != nil || u.String() != "https://api.linear.app/graphql" {
		t.Errorf("GraphQL URL = %s, %v", u, err)
	}
	checkPins(t, m, map[string]string{
		"linear.graphql.viewer":          "query Viewer { viewer { id name email organization { id name } } }",
		"linear.graphql.assigned_issues": `query AssignedIssues { viewer { assignedIssues(first: 50, filter: { state: { type: { nin: ["completed", "canceled"] } } }) { nodes { id identifier title url priority updatedAt state { name type } team { key } } } } }`,
		"linear.graphql.notifications":   "query Notifications { notifications(first: 50) { nodes { id type readAt createdAt } } }",
	})
	checkMutations(t, m, map[string]string{
		"issueDelete":        "linear.mutation.destroy",
		"commentDelete":      "linear.mutation.destroy",
		"commentCreate":      "linear.mutation.comment",
		"issueCreate":        "linear.mutation.issue_create",
		"issueUpdate":        "linear.mutation.issue",
		"webhookCreate":      "",
		"apiKeyCreate":       "",
		"organizationUpdate": "",
	})
}

func TestRawGoogle(t *testing.T) {
	m, r, b := loadRaw(t, "google", nil)
	checkRaw(t, r, b, []rawCase{
		// Gmail on its own host: op routes classify below /gmail/v1.
		{"GET", "/gmail/v1/users/me/messages/m1", manifest.ByOp, manifest.KindRead, "", "https://gmail.googleapis.com/gmail/v1/users/me/messages/m1"},
		{"POST", "/gmail/v1/users/me/messages/send", manifest.ByOp, manifest.KindWrite, "google.message.send@1", ""},
		{"POST", "/gmail/v1/users/me/messages/m1/modify", manifest.ByOp, manifest.KindWrite, "google.message.labels.update@1", ""},
		{"DELETE", "/gmail/v1/users/me/messages/m1", manifest.ByPattern, manifest.KindWrite, "google.write.mail_delete", ""},
		{"POST", "/gmail/v1/users/me/messages/batchModify", manifest.ByPattern, manifest.KindWrite, "google.write.mail_batch_modify", ""},
		{"POST", "/gmail/v1/users/me/messages/import", manifest.ByDefault, manifest.KindWrite, "", ""},
		// Calendar on www.googleapis.com: op routes classify below /calendar/v3.
		{"GET", "/calendar/v3/calendars/primary/events", manifest.ByOp, manifest.KindRead, "", "https://www.googleapis.com/calendar/v3/calendars/primary/events"},
		{"DELETE", "/calendar/v3/calendars/primary/events/e1", manifest.ByOp, manifest.KindWrite, "google.calendar.event.delete@1", ""},
		{"POST", "/calendar/v3/freeBusy", manifest.ByPattern, manifest.KindRead, "google.read.calendar_freebusy", ""},
		{"GET", "/calendar/v3/users/me/settings", manifest.ByDefault, manifest.KindRead, "", ""},
		{"POST", "/calendar/v3/calendars/primary/acl", manifest.ByDefault, manifest.KindWrite, "", ""},
		// Drive.
		{"GET", "/drive/v3/files", manifest.ByOp, manifest.KindRead, "", "https://www.googleapis.com/drive/v3/files"},
		{"GET", "/drive/v3/files/f1", manifest.ByOp, manifest.KindRead, "", ""},
		{"GET", "/drive/v3/files/f1/export", manifest.ByOp, manifest.KindRead, "", ""},
		{"GET", "/drive/v3/files/f1/revisions/r1", manifest.ByOp, manifest.KindRead, "", ""},
		// Only details, and a download that answers with a job that leads to a link: an unknown write.
		{"GET", "/drive/v3/files/f1/revisions", manifest.ByDefault, manifest.KindRead, "", ""},
		{"GET", "/drive/v3/changes", manifest.ByDefault, manifest.KindRead, "", ""},
		{"POST", "/drive/v3/files/f1/download", manifest.ByDefault, manifest.KindWrite, "", ""},
		{"DELETE", "/drive/v3/files/f1", manifest.ByPattern, manifest.KindWrite, "google.write.drive_delete", ""},
		{"POST", "/upload/drive/v3/files", manifest.ByPattern, manifest.KindWrite, "google.write.drive_upload", "https://www.googleapis.com/upload/drive/v3/files"},
		{"POST", "/drive/v3/files/f1/permissions", manifest.ByDefault, manifest.KindWrite, "", ""},
	})
	// Drive answers a file's details and its content on one path: who may only see the details can't fetch the content there.
	const details, text = "google.drive.file.get@1", "google.drive.file.text.get@1"
	for _, c := range []struct {
		path    string
		allowed []string
		want    bool
	}{{"/drive/v3/files/f1", []string{details}, false}, {"/drive/v3/files/f1", []string{text}, false}, {"/drive/v3/files/f1", []string{details, text}, true},
		{"/drive/v3/files/f1/export", []string{details}, false}, {"/drive/v3/files/f1/export", []string{text}, true},
		// The content of a revision, and a comment's quote of the file; and the same paths spelt another way.
		{"/drive/v3/files/f1/revisions/r1", []string{details}, false}, {"/drive/v3/files/f1/revisions/r1", []string{details, text}, true},
		{"/drive/v3/files/f1/comments", []string{details}, false}, {"/drive/v3/files/f1/comments/c1", []string{details}, false},
		{"/drive/v3/FILES/f1/Revisions/r1", []string{details}, false}} {
		for _, method := range []string{"GET", "HEAD"} {
			got, err := r.Classify(method, c.path)
			if err != nil || !got.Known || got.RawAllowed(func(op string) bool { return slices.Contains(c.allowed, op) }) != c.want {
				t.Errorf("%s %s with %q allowed: not %v (known %v, %v)", method, c.path, c.allowed, c.want, got.Known, err)
			}
		}
	}
	checkRefused(t, r, b, append([]rawRefusal{
		// Settings (forwarding, filters, delegates, send-as) and push notifications are left out.
		{"POST", "/gmail/v1/users/me/settings/forwardingAddresses", manifest.ErrOutsideRaw},
		{"POST", "/gmail/v1/users/me/watch", manifest.ErrOutsideRaw},
		// Another mailbox, even one delegated to the account.
		{"GET", "/gmail/v1/users/boss@example.com/messages", manifest.ErrOutsideRaw},
		// Each API on its own host: a path names its base.
		{"GET", "/users/me/messages", manifest.ErrOutsideRaw},
		{"GET", "/youtube/v3/channels", manifest.ErrOutsideRaw},
		// Other ways to a file in Drive: the old version, the address for large downloads, several requests in one.
		{"GET", "/drive/v2/files/f1", manifest.ErrOutsideRaw},
		{"GET", "/download/drive/v3/files/f1", manifest.ErrOutsideRaw},
		{"POST", "/batch/drive/v3", manifest.ErrOutsideRaw},
		{"GET", "/drive/v3/files/f1/revision%73/r1", manifest.ErrBadPath},
		{"GET", "/drive/v3/files/f1%2Frevisions/r1", manifest.ErrBadPath},
		{"GET", "/oauth2/v2/userinfo", manifest.ErrOutsideRaw},
	}, escapes...), []string{
		"https://www.googleapis.com/gmail/v1/users/me/messages", // Gmail under the other base's host
		"https://gmail.googleapis.com/calendar/v3/calendars/primary/events",
		"https://openidconnect.googleapis.com/v1/userinfo",
		"https://oauth2.googleapis.com/token",
		"https://www.googleapis.com/storage/v1/b",
	})
	// The rate group of a raw request follows its API.
	for path, want := range map[string]string{"/gmail/v1/users/me/labels": "gmail", "/calendar/v3/colors": "calendar",
		"/drive/v3/about": "drive", "/upload/drive/v3/files": "drive"} {
		if got := m.RawRateGroup(path); got != want {
			t.Errorf("rate group of %s = %q, want %q", path, got, want)
		}
	}
}
