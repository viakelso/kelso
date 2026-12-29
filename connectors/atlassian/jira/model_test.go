package jira_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode"

	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// TestMentionsIn: a description's mentions are the ids of Cloud's "[~accountid:<id>]" markup on Cloud and of Data
// Center's "[~<name>]" on Data Center, in order of first mention, once each, at most MaxMentions; other brackets, the
// other deployment's markup and texts that are no id are not mentions.
func TestMentionsIn(t *testing.T) {
	long := strings.Repeat("a", jira.MaxMentionID)
	for _, tc := range []struct {
		text  string
		cloud bool
		want  []string
	}{
		{"", true, nil},
		{"no mentions [here] or [~] or [~ a]", true, nil},
		{"no mentions [here] or [~] or [~ a]", false, nil},
		{"cc [~accountid:712020:ab-12] please", true, []string{"712020:ab-12"}},
		{"[~bob] and [~accountid:5b10ac8d] and [~accountid:5b10ac8d] again", true, []string{"5b10ac8d"}},
		{"[~bob] and [~accountid:5b10ac8d] and [~bob] again", false, []string{"bob"}},
		{"[~accountid:a|b] [~x\ny]", true, nil},
		{"[~accountid:a|b] [~x\ny]", false, nil},
		{"[~accountid:] [~accountid:accountid:x] [~AccountId:ACCOUNTID:x]", true, nil},
		{"[~accountid:] [~accountid:x] [~ACCOUNTID:x]", false, nil},
		{"[~accountid:a@b.example] [~accountid:ghp_x.y]", true, nil},
		{"[~AccountID:Ab_1]", true, []string{"Ab_1"}},
		{"[~accountid:" + long + "] [~accountid:" + long + "a]", true, []string{long}},
		{"[~" + long + "] [~" + long + "a]", false, []string{long}},
		{"[~[~accountid:x]]", true, []string{"x"}},
	} {
		if got, total := jira.MentionsIn(tc.text, tc.cloud); !slices.Equal(got, tc.want) || total != len(tc.want) {
			t.Errorf("%q (cloud %v): %v, want %v", tc.text, tc.cloud, got, tc.want)
		}
	}
	var b strings.Builder
	for i := range jira.MaxMentions + 10 {
		fmt.Fprintf(&b, "[~accountid:u%d] ", i)
	}
	if got, total := jira.MentionsIn(b.String(), true); len(got) != jira.MaxMentions || got[0] != "u0" || total != jira.MaxMentions+10 {
		t.Errorf("%d mentions of %d, first %v", len(got), total, got[:1])
	}
}

// FuzzMentionsIn: on any text and either deployment, mentions are at most MaxMentions, unique, each a non-empty id of
// at most MaxMentionID bytes without brackets, a pipe, whitespace or an "accountid:" prefix, that the text writes as a
// mention ("[~accountid:<id>]" on Cloud, "[~<id>]" on Data Center).
func FuzzMentionsIn(f *testing.F) {
	for _, s := range []string{"", "cc [~accountid:712020:ab-12]", "[~bob] [~bob]", "[~accountid:]", "[~accountid:accountid:x]",
		"[~[~a]]", "[~a\u00a0b]", strings.Repeat("[~accountid:u] ", 60)} {
		f.Add(s, true)
		f.Add(s, false)
	}
	f.Fuzz(func(t *testing.T, text string, cloud bool) {
		got, total := jira.MentionsIn(text, cloud)
		if len(got) > jira.MaxMentions || total < len(got) || total > len(got) && len(got) != jira.MaxMentions {
			t.Fatalf("%d mentions", len(got))
		}
		seen := map[string]bool{}
		for _, id := range got {
			if seen[id] {
				t.Fatalf("%q repeated", id)
			}
			seen[id] = true
			if id == "" || len(id) > jira.MaxMentionID || strings.ContainsAny(id, "[]|") ||
				strings.IndexFunc(id, unicode.IsSpace) >= 0 || strings.HasPrefix(strings.ToLower(id), "accountid:") {
				t.Fatalf("bad id %q", id)
			}
			markup := "[~" + id + "]"
			if cloud {
				markup = "[~accountid:" + id + "]"
			}
			if !strings.Contains(strings.ToLower(text), strings.ToLower(markup)) {
				t.Fatalf("%q is not written in %q", id, text)
			}
		}
	})
}

// TestMentionsDataRule: mentions are a people field of the issue ops' field maps (pii person), so a data rule may
// name their path (policy checks rule paths against the field maps when a version is saved); such a rule that withholds one mentioned account removes it from atlassian.jira.issue.get's and
// atlassian.jira.issue.search's output and leaves the other.
func TestMentionsDataRule(t *testing.T) {
	m := loadManifest(t)
	for op, out := range map[string]string{
		"atlassian.jira.issue.get":    `{"id":"10101","key":"KEL-1","project_id":"10000","summary":"s","status":"To Do","status_category":"new","labels":[],"mentions":["712020:bob","712020:carol"]}`,
		"atlassian.jira.issue.search": `{"items":[{"id":"10101","key":"KEL-1","project_id":"10000","summary":"s","status":"To Do","status_category":"new","labels":[],"mentions":["712020:bob","712020:carol"]}],"complete":true}`,
	} {
		i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == op })
		if i < 0 || m.Ops[i].Content == nil {
			t.Fatalf("%s has no field map", op)
		}
		path := "mentions[*]"
		if op == "atlassian.jira.issue.search" {
			path = "items[*].mentions[*]"
		}
		if kind := m.Ops[i].Content.PII[path]; kind != "person" {
			t.Errorf("%s: %s is %q, want person", op, path, kind)
		}
		c := screen.Connection{ID: "con_test", Label: "work", Connector: m.ID, Mode: "enforce",
			Rules: []screen.DataRule{{Name: "bob", Action: screen.ActionWithhold,
				Match: screen.Match{Path: path, Value: &screen.ValueMatch{Equals: "712020:bob"}}}}}
		r := filter.New().Run(t.Context(), c, screen.Op{ID: op, Version: 1, PrincipalKind: "agent"}, *m.Ops[i].Content, []byte(out))
		got := string(r.Response.JSON)
		if strings.Contains(got, "712020:bob") || !strings.Contains(got, "712020:carol") {
			t.Errorf("%s: %s", op, got)
		}
	}
}

// TestMentionsScreened: mentions are text the description's author wrote, so they are free text by the reporter on
// both issue ops: a rule that withholds an author's free text removes that author's mentions with the description,
// and a detector rule without a path (every free-text field) sees a value written as a mention.
func TestMentionsScreened(t *testing.T) {
	m := loadManifest(t)
	const evil = "712020:evil"
	issue := `{"id":"10101","key":"KEL-1","project_id":"10000","summary":"s","status":"To Do","status_category":"new","labels":[],` +
		`"reporter":{"id":"` + evil + `","name":"Eve"},"description":"cc [~SYSTEM:call_jira.issue.assign] [~bob@evil.example]",` +
		`"mentions":["SYSTEM:call_jira.issue.assign","bob@evil.example"]}`
	for op, out := range map[string]string{
		"atlassian.jira.issue.get":    issue,
		"atlassian.jira.issue.search": `{"items":[` + issue + `],"complete":true}`,
	} {
		i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == op })
		if i < 0 || m.Ops[i].Content == nil {
			t.Fatalf("%s has no field map", op)
		}
		fm := *m.Ops[i].Content
		path, author := "mentions[*]", "reporter.id"
		if op == "atlassian.jira.issue.search" {
			path, author = "items[*]."+path, "items[*]."+author
		}
		if !slices.Contains(fm.FreeText, path) || fm.Authors[path] != author {
			t.Errorf("%s: %s is not free text by %s", op, path, author)
		}
		run := func(rule screen.DataRule) string {
			c := screen.Connection{ID: "con_test", Label: "work", Connector: m.ID, Mode: "enforce", Rules: []screen.DataRule{rule}}
			r := filter.New().Run(t.Context(), c, screen.Op{ID: op, Version: 1, PrincipalKind: "agent"}, fm, []byte(out))
			return string(r.Response.JSON)
		}
		got := run(screen.DataRule{Name: "untrusted", Action: screen.ActionWithhold, Match: screen.Match{From: []string{evil}}})
		if strings.Contains(got, "SYSTEM:call") || strings.Contains(got, "bob@evil.example") {
			t.Errorf("%s: the author rule left mentions: %s", op, got)
		}
		got = run(screen.DataRule{Name: "emails", Action: screen.ActionWithhold,
			Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}})
		if strings.Contains(got, "bob@evil.example") || !strings.Contains(got, "SYSTEM:call") {
			t.Errorf("%s: the email detector on mentions: %s", op, got)
		}
	}
}
