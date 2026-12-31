package app

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// TestApprovalsListFilters: the list's filters reach the API as it takes them (a connection label resolved to its
// id, times as instants), and bad values are usage errors before any request.
func TestApprovalsListFilters(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Connections = []gen.Connection{{Id: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Label: "github-org", Connector: "github",
		ConnectorMajor: 1, Status: gen.ConnectionStatusActive}}
	const a1, a2, a3 = "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "apr_cccccccccccccccccccccccccc"
	merge := approval(a1, "Merge PR #412")
	comment := approval(a2, "Comment on #9")
	comment.Op = "github.issue.comment@1"
	comment.Requester.Chain = []string{"usr_a", "dev_laptop"}
	old := approval(a3, "Old merge")
	old.Status, old.CreatedAt = gen.ApprovalStatusExecuted, time.Now().Add(-10*24*time.Hour)
	h.g.Approvals[a1], h.g.Approvals[a2], h.g.Approvals[a3] = merge, comment, old

	ids := func(args ...string) []string {
		t.Helper()
		r := h.run(append([]string{"approvals", "list"}, args...)...)
		var list []map[string]any
		if r.code != 0 || json.Unmarshal([]byte(r.out), &list) != nil {
			t.Fatalf("%v: %d %s %s", args, r.code, r.out, r.err)
		}
		var out []string
		for _, a := range list {
			out = append(out, a["id"].(string))
		}
		return out
	}
	same := func(got []string, want ...string) bool {
		if len(got) != len(want) {
			return false
		}
		for _, w := range want {
			if !strings.Contains(strings.Join(got, ","), w) {
				return false
			}
		}
		return true
	}
	if got := ids("--op", "github.pull.merge", "--status", "pending"); !same(got, a1) {
		t.Fatalf("op without version: %v", got)
	}
	// A history filter without --status lists every status (the history, not the inbox); none lists the inbox.
	if got := ids("--op", "github.pull.merge"); !same(got, a1, a3) {
		t.Fatalf("a history filter without --status: %v", got)
	}
	if q := h.g.ApprovalQueries[len(h.g.ApprovalQueries)-1]; q.Status == nil || len(*q.Status) != len(approvalStatuses) {
		t.Fatalf("a history filter without --status asked for %v", q.Status)
	}
	if got := ids("--since", "30d"); !same(got, a1, a2, a3) {
		t.Fatalf("--since without --status: %v", got)
	}
	if got := ids(); !same(got, a1, a2) {
		t.Fatalf("no filter lists the pending ones: %v", got)
	}
	if got := ids("--op", "github.issue.comment@1"); !same(got, a2) {
		t.Fatalf("op with version: %v", got)
	}
	if got := ids("--requester", "dev_laptop"); !same(got, a2) {
		t.Fatalf("requester: %v", got)
	}
	if got := ids("--connection", "github-org", "--status", "pending,executed"); !same(got, a1, a2, a3) {
		t.Fatalf("connection by label: %v", got)
	}
	q := h.g.ApprovalQueries[len(h.g.ApprovalQueries)-1]
	if q.Connection == nil || *q.Connection != "con_aaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("the label went to the API as %v", q.Connection)
	}
	if got := ids("--status", "executed", "--since", "7d"); len(got) != 0 {
		t.Fatalf("since 7d: %v", got)
	}
	day := old.CreatedAt.Local().Format(time.DateOnly)
	if got := ids("--status", "executed", "--since", day, "--until", day); !same(got, a3) {
		t.Fatalf("one day: %v", got)
	}
	q = h.g.ApprovalQueries[len(h.g.ApprovalQueries)-1]
	if q.Since == nil || q.Until == nil || q.Until.Sub(*q.Since) < 23*time.Hour || q.Until.Sub(*q.Since) > 25*time.Hour {
		t.Fatalf("a day is [midnight, next midnight): %v %v", q.Since, q.Until)
	}
	n := len(h.g.ApprovalQueries)
	for _, bad := range [][]string{
		{"--since", "yesterday"}, {"--until", "-3h"}, {"--since", "1h", "--until", "2h"},
		{"--op", strings.Repeat("x", 201)}, {"--requester", "usr_a usr_b"}, {"--status", "pending,nope"},
	} {
		if r := h.run(append([]string{"approvals", "list"}, bad...)...); r.code != 2 {
			t.Errorf("%v: exit %d, want 2 (usage): %s", bad, r.code, r.err)
		}
	}
	if len(h.g.ApprovalQueries) != n {
		t.Fatalf("a usage error still asked the gateway")
	}
}

func TestTimeRange(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 30, 0, 0, time.Local)
	for _, c := range []struct {
		since, until string
		s, u         time.Time
		bad          bool
	}{
		{since: "90m", s: now.Add(-90 * time.Minute)},
		{since: "7d", s: now.Add(-7 * 24 * time.Hour)},
		{since: "2026-12-01", until: "2026-12-01", s: time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local), u: time.Date(2026, 12, 2, 0, 0, 0, 0, time.Local)},
		{until: "2026-12-08T10:00:00Z", u: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)},
		{since: "0d", bad: true}, {since: "-1h", bad: true}, {since: "12/01/2026", bad: true},
		{since: "2026-12-02", until: "2026-12-01", bad: true},
	} {
		s, u, err := timeRange(c.since, c.until, now)
		if c.bad != (err != nil) || !c.bad && (!s.Equal(c.s) || !u.Equal(c.u)) {
			t.Errorf("%q %q: %v %v %v", c.since, c.until, s, u, err)
		}
	}
}

// The table shows what an entry is about, whether its summary lies in the content or, from before the split, in the entry.
func TestAuditListShowsSummaries(t *testing.T) {
	h, l, _ := auditHarness(t)
	since := strconv.FormatUint(l.Size(), 10)
	l.Append(map[string]any{"kind": "admin", "event": "policy.activated", "summary": "the old entry"})
	l.AppendV2(map[string]any{"kind": "admin", "event": "policy.activated"}, map[string]any{"summary": "the new entry"})
	r := h.run("audit", "list", "--plain", "--since-seq", since)
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	if r.code != 0 || len(lines) != 2 || !strings.Contains(lines[0], "\tthe old entry\t") || !strings.Contains(lines[1], "\tthe new entry\t") {
		t.Fatalf("%d %q %s", r.code, r.out, r.err)
	}
}

// TestAuditList: kelso audit list pages through the entries after --since-seq up to --limit, and passes the
// filters on as the API takes them.
func TestAuditList(t *testing.T) {
	h, l, srv := auditHarness(t)
	for i := range 5 {
		l.Append(map[string]any{"kind": "admin", "event": "policy.activated", "summary": "version " + string(rune('1'+i))})
	}
	h.g.Connections = []gen.Connection{{Id: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Label: "github-org", Connector: "github",
		ConnectorMajor: 1, Status: gen.ConnectionStatusActive}}
	list := func(args ...string) []map[string]any {
		t.Helper()
		r := h.run(append([]string{"audit", "list"}, args...)...)
		var out []map[string]any
		if r.code != 0 || json.Unmarshal([]byte(r.out), &out) != nil {
			t.Fatalf("%v: %d %s %s", args, r.code, r.out, r.err)
		}
		return out
	}
	all := list()
	if uint64(len(all)) != l.Size() || all[0]["seq"].(float64) != 1 {
		t.Fatalf("every entry from the first: %d of %d", len(all), l.Size())
	}
	got := list("--since-seq", "3", "--limit", "4")
	if len(got) != 4 || got[0]["seq"].(float64) != 4 || got[3]["seq"].(float64) != 7 {
		t.Fatalf("since 3, 4 entries: %v", got)
	}
	admin := list("--kind", "admin", "--limit", "3")
	if len(admin) != 3 {
		t.Fatalf("kind admin, limit 3: %d", len(admin))
	}
	for _, e := range admin {
		if e["kind"] != "admin" {
			t.Fatalf("kind filter: %v", e)
		}
	}
	srvBefore := len(srv.Requests())
	list("--connection", "github-org", "--principal", "agt_b", "--limit", "250")
	var sawPaging bool
	for _, q := range srv.Requests()[srvBefore:] {
		if !strings.HasPrefix(q, "/v1/audit/entries") {
			continue
		}
		if !strings.Contains(q, "connection=con_aaaaaaaaaaaaaaaaaaaaaaaaaa") || !strings.Contains(q, "principal=agt_b") {
			t.Fatalf("filters not passed on: %s", q)
		}
		sawPaging = sawPaging || strings.Contains(q, "limit=200")
	}
	if !sawPaging {
		t.Fatalf("a limit over the page size asks for pages of 200: %v", srv.Requests()[srvBefore:])
	}
	// --since and --until: the entries written in [since, until), on every page.
	from, to := all[3]["time"].(string), all[7]["time"].(string)
	srvBefore = len(srv.Requests())
	ranged := list("--since", from, "--until", to, "--limit", "2")
	if len(ranged) != 2 || ranged[0]["seq"] != all[3]["seq"] || ranged[1]["seq"] != all[4]["seq"] {
		t.Fatalf("since %s until %s, limit 2: %v", from, to, ranged)
	}
	if ranged = list("--since", from, "--until", to); len(ranged) != 4 || ranged[3]["seq"] != all[6]["seq"] {
		t.Fatalf("since %s until %s: %v", from, to, ranged)
	}
	for _, q := range srv.Requests()[srvBefore:] {
		if strings.HasPrefix(q, "/v1/audit/entries") && (!strings.Contains(q, "since=") || !strings.Contains(q, "until=")) {
			t.Fatalf("the time range not passed on: %s", q)
		}
	}
	if got := list("--since", "1h"); len(got) != 0 {
		t.Fatalf("nothing in the last hour (the log is from 2026-12-05): %v", got)
	}
	if r := h.run("audit", "list", "--json", "--limit", "2"); r.code != 0 || !strings.HasPrefix(strings.TrimSpace(r.out), "[") {
		t.Fatalf("--json: %d %s", r.code, r.out)
	}
	for _, bad := range [][]string{{"--since-seq", "-1"}, {"--limit", "0"}, {"--limit", "10001"}, {"--kind", "nope"}, {"--principal", "a b"},
		{"--since", "yesterday"}, {"--until", "-1h"}, {"--since", "2026-12-05", "--until", "2026-12-04"}} {
		if r := h.run(append([]string{"audit", "list"}, bad...)...); r.code != 2 {
			t.Errorf("%v: exit %d, want 2", bad, r.code)
		}
	}
}
