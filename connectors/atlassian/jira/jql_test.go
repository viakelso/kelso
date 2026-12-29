package jira_test

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/atlassian/jira"
)

// TestCheckJQL: a filter outside the allow-list grammar, or one that could leave its parentheses, reorder the
// results or ask about another issue, filter or project, is refused before anything is sent; an accepted one is
// re-rendered canonically.
func TestCheckJQL(t *testing.T) {
	tests := []struct {
		jql, want string // want "" with ok false: refused
		ok        bool
	}{
		{``, ``, true},
		{`status = "In Progress" AND labels = board`, `status = "In Progress" AND labels = board`, true},
		{`(Status = Done or labels in (a, 'b c')) and not assignee is empty`,
			`( status = Done OR labels IN ( a , "b c" ) ) AND NOT assignee IS EMPTY`, true},
		{`summary ~ "a ) OR (project = 2"`, `summary ~ "a ) OR (project = 2"`, true}, // parentheses inside a literal
		{`summary ~ 'it\'s' AND text ~ "say \"order by\" here"`, `summary ~ "it's" AND text ~ "say \"order by\" here"`, true},
		{`summary ~ "tab\thereA"`, `summary ~ "tab\there` + "A" + `"`, true},
		{"labels = bug\nAND status = Done", `labels = bug AND status = Done`, true},
		{`assignee = currentUser() AND updated >= startOfDay(-1d)`, `assignee = currentUser() AND updated >= startOfDay( -1d )`, true},
		{`assignee in membersOf("jira-developers")`, `assignee IN membersOf( "jira-developers" )`, true},
		{`sprint in openSprints() OR sprint is EMPTY`, `sprint IN openSprints() OR sprint IS EMPTY`, true},
		{`created >= -2w AND assignee = 712020:00000001`, `created >= -2w AND assignee = 712020:00000001`, true},
		{`assignee != EMPTY`, `assignee != EMPTY`, true},
		{`updated >= endOfMonth("+1M") AND created < startOfWeek()`, `updated >= endOfMonth( "+1M" ) AND created < startOfWeek()`, true},
		{`assignee in membersOf(developers)`, `assignee IN membersOf( developers )`, true},

		// The parentheses can't be left.
		{jql: `labels = bug) OR (project = 10002`},
		{jql: `labels = bug)`},
		{jql: `(labels = bug`},
		{jql: `) OR (`},
		// No ORDER BY.
		{jql: `labels = bug ORDER BY key`},
		{jql: "labels = bug order\tby key"},
		// Fields that name other issues, filters, projects or sub-queries: together they would be an oracle.
		{jql: `issuekey = SEC-1`},
		{jql: `key = SEC-1`},
		{jql: `id = 10106`},
		{jql: `issue in (SEC-1)`},
		{jql: `parent = SEC-1`},
		{jql: `"Epic Link" = SEC-1`},
		{jql: `"Parent Link" = SEC-1`},
		{jql: `project = SEC`},
		{jql: `filter = 12345`},
		{jql: `savedFilter = 12345`},
		{jql: `request = 5`},
		{jql: `issueFunction in linkedIssuesOf("project = SEC AND text ~ 'password'")`},
		{jql: `cf[10010] = x`},
		{jql: `component = 10500`},
		{jql: `fixVersion = "1.0"`},
		{jql: `sprint = 5`},
		{jql: `sprint = "SEC sprint 1"`},
		// Functions that take issues, filters or queries.
		{jql: `issue in linkedIssues("SEC-1")`},
		{jql: `labels in linkedIssues(SEC-1, blocks)`},
		{jql: `assignee in projectsWhereUserHasRole(Developers)`},
		{jql: `labels in subtasksOf("project = SEC")`},
		{jql: `labels in issueHistory()`},
		{jql: `status changed`},
		{jql: `status was Done`},
		{jql: `assignee = currentUser(SEC-1)x`},
		// Function arguments.
		{jql: `assignee = currentUser(SEC-1)`},
		{jql: `assignee = currentUser(x, y)`},
		{jql: `updated >= startOfDay(project)`},
		{jql: `updated >= startOfDay(-1d, 2)`},
		{jql: `updated >= now("-1d")`},
		{jql: `sprint in openSprints(10002)`},
		{jql: `assignee in membersOf()`},
		{jql: `assignee in membersOf(a, b)`},
		{jql: `assignee in membersOf(and)`},
		{jql: `assignee in membersOf("")`},
		{jql: `sprint in currentUser()`},
		{jql: `labels in openSprints()`},
		// Lexical refusals.
		{jql: `summary ~ "unterminated`},
		{jql: `summary ~ \") OR (project = 2 OR (summary ~ \"`},
		{jql: `summary ~ "bad \q escape"`},
		{jql: `summary ~ "\u0000"`},
		{jql: `labels = a.b`},
		{jql: `labels = a@b`},
		{jql: `labels = bug && status = Done`},
		{jql: `labels = bug || status = Done`},
		{jql: `!labels = bug`},
		{jql: `labels <> bug`},
		{jql: `labels = ＳＥＣ`},
		{jql: "labels = bug\x00"},
		{jql: "summary ~ \"a\x01b\""},
		{jql: "\xff"},
		{jql: strings.Repeat("a", jira.MaxJQL+1)},
		{jql: strings.Repeat("NOT ", 40) + "labels = x"},
		{jql: strings.Repeat("(", 40) + "labels = x" + strings.Repeat(")", 40)},
		{jql: `labels = and`},
		{jql: `labels =`},
		{jql: `labels`},
		{jql: `labels = a b`},
	}
	for _, tt := range tests {
		got, msg, ok := jira.CheckJQL(tt.jql)
		if ok != tt.ok || got != tt.want {
			t.Errorf("CheckJQL(%q) = %q, %v (%s); want %q, %v", tt.jql, got, ok, msg, tt.want, tt.ok)
		}
		if !ok && tt.jql != "" && strings.Contains(msg, tt.jql) {
			t.Errorf("CheckJQL(%q): the message echoes the input", tt.jql)
		}
	}
}

// TestBuildJQL: the project clause comes first and the filter stays inside its parentheses.
func TestBuildJQL(t *testing.T) {
	if got := jira.BuildJQL("10000", "", "", ""); got != "project = 10000 ORDER BY updated DESC" {
		t.Errorf("got %q", got)
	}
	if got := jira.BuildJQL("10000", "", "labels = x", "created_asc"); got != "project = 10000 AND (labels = x) ORDER BY created ASC" {
		t.Errorf("got %q", got)
	}
	// An involvement outside the fixed set never drops out of a bounded search: no JQL, which the op refuses.
	if got := jira.BuildJQL("10000", "commenter", "labels = x", ""); got != "" {
		t.Errorf("unknown involvement: %q", got)
	}
}

// Independent restatements of what an accepted filter must look like, for the property fuzz test.
var (
	literalRE = regexp.MustCompile(`"(?:\\[\s\S]|[^"\\])*"`)
	callRE    = regexp.MustCompile(`([A-Za-z0-9_:-]+)\(`)
	// fieldRE finds a word in front of an operator or IN / IS / NOT IN: a field.
	fieldRE   = regexp.MustCompile(`(?i)(?:^|[ (])([A-Za-z0-9_:-]+) (?:=|!=|>|>=|<|<=|~|!~|IN|IS|NOT IN) `)
	bannedRE  = regexp.MustCompile(`(?i)^(project|issue|issuekey|key|id|parent|filter|savedfilter|request|issuefunction|cf\[.*|component|fixversion|affectedversion|epic.*|parent.*)$`)
	okCallsRE = regexp.MustCompile(`^(currentUser|currentLogin|lastLogin|now|startOf(Day|Week|Month|Year)|endOf(Day|Week|Month|Year)|membersOf|openSprints|closedSprints|futureSprints)$`)
	controlRE = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)
)

// checkRendered checks an accepted filter's rendering against the restatements: literals are double-quoted with
// escapes only; outside them only words, operators, parentheses and commas, balanced; every call an allowed
// function; no banned field; no ORDER BY.
func checkRendered(t *testing.T, in, r string) {
	t.Helper()
	if !utf8.ValidString(r) || controlRE.MatchString(r) {
		t.Fatalf("CheckJQL(%q) rendered %q: invalid text", in, r)
	}
	rest := literalRE.ReplaceAllString(r, "L")
	if strings.ContainsAny(rest, `"'\`) {
		t.Fatalf("CheckJQL(%q) rendered %q: a quote or backslash outside a literal", in, r)
	}
	depth := 0
	for _, c := range rest {
		switch c {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				t.Fatalf("CheckJQL(%q) rendered %q: unbalanced", in, r)
			}
		}
	}
	if depth != 0 {
		t.Fatalf("CheckJQL(%q) rendered %q: unbalanced", in, r)
	}
	for _, m := range callRE.FindAllStringSubmatch(rest, -1) {
		if !okCallsRE.MatchString(m[1]) {
			t.Fatalf("CheckJQL(%q) rendered %q: function %s", in, r, m[1])
		}
	}
	for _, m := range fieldRE.FindAllStringSubmatch(rest, -1) {
		if bannedRE.MatchString(m[1]) {
			t.Fatalf("CheckJQL(%q) rendered %q: field %s", in, r, m[1])
		}
	}
	if regexp.MustCompile(`(?i)\border\b`).MatchString(rest) {
		t.Fatalf("CheckJQL(%q) rendered %q: ORDER", in, r)
	}
}

// FuzzCheckJQL: CheckJQL never panics; an accepted filter's rendering satisfies the independent restatements, is a
// fixed point (it renders to itself), and, wrapped by the search, parses with the fake's JQL grammar (when that
// grammar knows its fields) as "project = <id> AND …" with the project clause at the top level.
func FuzzCheckJQL(f *testing.F) {
	for _, s := range []string{
		``, `labels = 1`, `summary ~ "x)"`, `(labels = a) OR (status = b)`, `labels = 1) OR (status = 2`,
		`labels = x ORDER BY key`, `summary ~ "\"" ) (`, `summary ~ 'a\'b'`, `text ~ "y`, `issuekey = SEC-1`,
		`assignee = currentUser()`, `issue in linkedIssues("SEC-1")`, `sprint in openSprints()`, "labels = a\nOR NOT labels = b",
		`summary ~ ") OR project = 2 OR ("`, `updated >= startOfDay(-1d)`, `labels in (a, "b", 'c')`, `assignee is not empty`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, msg, ok := jira.CheckJQL(s)
		if !ok {
			if msg == "" {
				t.Fatalf("CheckJQL(%q): message %q", s, msg)
			}
			return
		}
		if r == "" {
			return
		}
		checkRendered(t, s, r)
		if again, _, ok := jira.CheckJQL(r); !ok || again != r {
			t.Fatalf("CheckJQL(%q) rendered %q, which renders to %q, %v", s, r, again, ok)
		}
		q := jira.BuildJQL("10000", "", r, "")
		if parsed, confined := fakes.JiraJQLConfined(q, "10000"); parsed && !confined {
			t.Fatalf("%q parses with the project clause not at the top level", q)
		}
	})
}
