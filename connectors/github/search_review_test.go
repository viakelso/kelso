package github_test

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
)

// Tests of the search, checks and review ops: github.search.issues, github.pull.checks.get (and ci on
// github.pull.get) and github.pull.review.create and github.pull.approve. Their goldens are in TestConformance.

const (
	approveInput = `{"owner":"kelso-test","name":"widgets","number":3,"commit_id":"` + head + `"}`
	commentInput = `{"owner":"kelso-test","name":"widgets","number":3,"event":"COMMENT","commit_id":"` + head + `","body":"Ready once CI passes."}`
)

// TestSearchQueryIsFixed: whatever the arguments, the q parameter is made of the fixed qualifiers only, and an
// input outside the fixed sets is refused before anything is sent (the schema refuses it first; the op checks again).
func TestSearchQueryIsFixed(t *testing.T) {
	m := loadManifest(t)
	for _, tt := range []struct{ input, q string }{
		{`{"involvement":"involves"}`, "involves:@me"},
		{`{"involvement":"review-requested","type":"pr","state":"open"}`, "review-requested:@me is:pr is:open"},
		{`{"involvement":"author","type":"issue","state":"closed","since":"2026-01-15T09:30:00Z"}`, "author:@me is:issue is:closed updated:>=2026-01-15T09:30:00Z"},
		{`{"involvement":"assignee"}`, "assignee:@me"},
	} {
		ctx := newStub(t, m, "github.search.issues", func(*kit.Prepared) *kit.Response {
			return jsonResp(200, `{"total_count":0,"incomplete_results":false,"items":[]}`)
		})
		if _, err := github.SearchIssues.Invoke(ctx, []byte(tt.input)); err != nil || len(ctx.sent) != 1 {
			t.Fatalf("%s: %v, sent %d", tt.input, err, len(ctx.sent))
		}
		u, err := url.Parse(ctx.sent[0].Path + "?" + ctx.sent[0].RawQuery)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("q") != tt.q || q.Get("sort") != "updated" || q.Get("order") != "desc" || u.Path != "/search/issues" {
			t.Errorf("%s: sent %s", tt.input, u)
		}
	}
	for _, bad := range []string{
		`{}`, `{"involvement":"involves:x"}`, `{"involvement":"commenter"}`, `{"involvement":"involves","q":"x"}`,
		`{"involvement":"involves","since":"2026-01-15T09:30:00Z repo:a/b"}`, `{"involvement":"involves","type":"pr is:open"}`,
	} {
		ctx := newStub(t, m, "github.search.issues", nil)
		_, err := github.SearchIssues.Invoke(ctx, []byte(bad))
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput || len(ctx.sent) != 0 {
			t.Errorf("%s: %v, sent %d", bad, err, len(ctx.sent))
		}
	}
	// Run checks again even when a caller skipped the schema.
	if _, err := github.SearchIssues.Run(newStub(t, m, "github.search.issues", nil), github.SearchIssuesIn{Involvement: "involves repo:a/b"}); err == nil {
		t.Error("an involvement outside the fixed set was sent")
	}
	if _, err := github.SearchIssues.Run(newStub(t, m, "github.search.issues", nil), github.SearchIssuesIn{Involvement: "author", Since: "2026-01-15T09:30:0 OR"}); err == nil {
		t.Error("a since outside the pattern was sent")
	}
}

// TestSearchWithholdsItemsWithoutARepo: an item whose repository_url isn't a repository is withheld (repo-scoped
// rules couldn't apply to it), and GitHub's incomplete_results makes the page incomplete.
func TestSearchWithholdsItemsWithoutARepo(t *testing.T) {
	m := loadManifest(t)
	// A page that is not complete without a next says why (incomplete).
	for _, tt := range []struct {
		body       string
		items      int
		complete   bool
		incomplete kit.Incomplete
	}{
		{`{"incomplete_results":false,"items":[{"id":1,"number":1,"repository_url":"https://api.github.com/repos/a/b"}]}`, 1, true, nil},
		{`{"incomplete_results":true,"items":[{"id":1,"number":1,"repository_url":"https://api.github.com/repos/a/b"}]}`, 1, false, kit.Incomplete{kit.IncompleteServiceTimeout}},
		{`{"incomplete_results":false,"items":[{"id":1,"number":1,"repository_url":"https://api.github.com/orgs/a"},{"id":2}]}`, 0, false, kit.Incomplete{kit.IncompleteWithheld}},
		// Withheld items on a page GitHub's search answered only in part: both reasons, so the page never reads as
		// one that only left items out (every other item listed).
		{`{"incomplete_results":true,"items":[{"id":1,"number":1,"repository_url":"https://api.github.com/orgs/a"},{"id":2,"number":2,"repository_url":"https://api.github.com/repos/a/b"}]}`, 1, false, kit.Incomplete{kit.IncompleteWithheld, kit.IncompleteServiceTimeout}},
	} {
		ctx := newStub(t, m, "github.search.issues", func(*kit.Prepared) *kit.Response { return jsonResp(200, tt.body) })
		out, err := github.SearchIssues.Invoke(ctx, []byte(`{"involvement":"involves"}`))
		if err != nil {
			t.Fatal(err)
		}
		p := out.(kit.Page[github.IssueSummary])
		if len(p.Items) != tt.items || p.Complete != tt.complete || !slices.Equal(p.Incomplete, tt.incomplete) {
			t.Errorf("%s: %+v", tt.body, p)
		}
	}
}

// TestSearchAgainstTheFake: the fake's search finds the pull request whose review is requested from the account in
// a repository the account doesn't own, and a token without the repo scope doesn't see the private repository.
func TestSearchAgainstTheFake(t *testing.T) {
	env := fakes.Start(t)
	m := loadManifest(t)
	tok := canary.GitHubPAT("public-repo-only")
	env.Tokens.Add(tok, fakes.Grant{Service: fakes.ServiceGitHub, Account: fakes.GitHubLogin, Scopes: []string{"public_repo"}, Expires: time.Now().Add(time.Hour)})
	ctx := fakeCtx(t, env, m, "github.search.issues", tok)
	out, err := github.SearchIssues.Invoke(ctx, []byte(`{"involvement":"involves"}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range out.(kit.Page[github.IssueSummary]).Items {
		got = append(got, it.Repo)
	}
	if !slices.Equal(got, []string{"kelso-test/site"}) {
		t.Errorf("without repo scope: %v", got)
	}
}

// TestCIFold: statuses and check runs fold into one state.
func TestCIFold(t *testing.T) {
	m := loadManifest(t)
	pull := jsonResp(200, pullJSON(``))
	for _, tt := range []struct {
		name, statuses, runs, state string
		complete                    bool
	}{
		{"nothing", `{"state":"pending","total_count":0,"statuses":[]}`, `{"total_count":0,"check_runs":[]}`, github.CINone, true},
		{"all passed", `{"total_count":1,"statuses":[{"state":"success"}]}`, `{"total_count":2,"check_runs":[{"status":"completed","conclusion":"success"},{"status":"completed","conclusion":"skipped"}]}`, github.CISuccess, true},
		{"status error", `{"total_count":1,"statuses":[{"state":"error"}]}`, `{"total_count":0,"check_runs":[]}`, github.CIFailure, true},
		{"run running", `{"total_count":0,"statuses":[]}`, `{"total_count":1,"check_runs":[{"status":"queued"}]}`, github.CIPending, true},
		{"cancelled beats running", `{"total_count":1,"statuses":[{"state":"pending"}]}`, `{"total_count":1,"check_runs":[{"status":"completed","conclusion":"cancelled"}]}`, github.CIFailure, true},
		{"more than a page", `{"total_count":150,"statuses":[{"state":"success"}]}`, `{"total_count":0,"check_runs":[]}`, github.CISuccess, false},
	} {
		ctx := newStub(t, m, "github.pull.checks.get", route(map[string]*kit.Response{
			"GET " + pullPath: pull,
			"GET /repos/kelso-test/widgets/commits/" + head + "/status":     jsonResp(200, tt.statuses),
			"GET /repos/kelso-test/widgets/commits/" + head + "/check-runs": jsonResp(200, tt.runs),
		}))
		out, err := github.PullChecksGet.Invoke(ctx, []byte(`{"owner":"kelso-test","name":"widgets","number":3}`))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if ci := out.(github.Checks).CI; ci.State != tt.state || ci.Complete != tt.complete {
			t.Errorf("%s: %+v", tt.name, ci)
		}
	}
}

// TestChecksRefuseABadHead: a head sha GitHub states that isn't a full sha never reaches a path.
func TestChecksRefuseABadHead(t *testing.T) {
	m := loadManifest(t)
	for _, op := range []struct {
		id    string
		input string
		op    kit.AnyOp
	}{
		{"github.pull.checks.get", `{"owner":"kelso-test","name":"widgets","number":3}`, github.PullChecksGet},
		{"github.pull.get", `{"owner":"kelso-test","name":"widgets","number":3,"ci":true}`, github.PullGet},
	} {
		ctx := newStub(t, m, op.id, route(map[string]*kit.Response{"GET " + pullPath: jsonResp(200, strings.Replace(pullJSON(``), head, "main/../x", 1))}))
		_, err := op.op.Invoke(ctx, json.RawMessage(op.input))
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.UpstreamError || len(ctx.sent) != 1 {
			t.Errorf("%s: %v, sent %d", op.id, err, len(ctx.sent))
		}
	}
	// Without ci, github.pull.get sends one request.
	ctx := newStub(t, m, "github.pull.get", route(map[string]*kit.Response{"GET " + pullPath: jsonResp(200, pullJSON(``))}))
	if out, err := github.PullGet.Invoke(ctx, []byte(`{"owner":"kelso-test","name":"widgets","number":3}`)); err != nil || len(ctx.sent) != 1 || out.(github.Pull).CI != nil {
		t.Errorf("pull.get without ci: %v, sent %d", err, len(ctx.sent))
	}
}

// TestReviewRefusesBeforeSending: a moved head is refused before the review is sent (and the preview warns), a
// REQUEST_CHANGES or COMMENT without a body is refused before anything is read, and the review body carries the
// bound members.
func TestReviewRefusesBeforeSending(t *testing.T) {
	m := loadManifest(t)
	answer := func(pull string) func(*kit.Prepared) *kit.Response {
		return route(map[string]*kit.Response{
			"GET " + pullPath:               jsonResp(200, pull),
			"POST " + pullPath + "/reviews": jsonResp(200, `{"id":5,"user":{"login":"kelso-octo"},"state":"APPROVED","commit_id":"`+head+`"}`),
		})
	}
	moved := strings.Replace(pullJSON(``), head, strings.Repeat("c", 40), 1)
	for _, tt := range []struct {
		id, in string
		op     kit.AnyOp
	}{{"github.pull.approve", approveInput, github.PullApprove}, {"github.pull.review.create", commentInput, github.PullReviewCreate}} {
		ctx := newStub(t, m, tt.id, answer(moved))
		pv, err := tt.op.RenderPreview(ctx, json.RawMessage(tt.in))
		if err != nil || !slices.ContainsFunc(pv.RiskNotes, func(s string) bool { return strings.HasPrefix(s, "Will be refused") }) {
			t.Errorf("%s preview %+v %v", tt.id, pv, err)
		}
		_, err = tt.op.Invoke(ctx, json.RawMessage(tt.in))
		var se *kit.Error
		if !errors.As(err, &se) || se.Class != kit.ErrConflict || len(ctx.writes()) != 0 {
			t.Errorf("%s head moved: %v, writes %v", tt.id, err, ctx.writes())
		}
	}
	// github.pull.review.create never approves, even when a caller skips the schema.
	if _, err := github.PullReviewCreate.Run(newStub(t, m, "github.pull.review.create", answer(pullJSON(``))),
		github.PullReviewCreateIn{IssueRef: github.IssueRef{RepoRef: github.RepoRef{Owner: "kelso-test", Name: "widgets"}, Number: 3},
			Event: github.EventApprove, CommitID: head, Body: "ok"}); err == nil {
		t.Error("review.create sent an approval")
	}

	for _, in := range []string{
		`{"owner":"kelso-test","name":"widgets","number":3,"event":"COMMENT","commit_id":"` + head + `"}`,
		`{"owner":"kelso-test","name":"widgets","number":3,"event":"REQUEST_CHANGES","commit_id":"` + head + `","body":"  \n"}`,
	} {
		ctx := newStub(t, m, "github.pull.review.create", answer(pullJSON(``)))
		_, perr := github.PullReviewCreate.RenderPreview(ctx, []byte(in))
		_, err := github.PullReviewCreate.Invoke(ctx, []byte(in))
		var ce, pe *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput || !errors.As(perr, &pe) || len(ctx.sent) != 0 {
			t.Errorf("%s: preview %v, run %v, sent %d", in, perr, err, len(ctx.sent))
		}
	}

	ctx := newStub(t, m, "github.pull.approve", answer(pullJSON(``)))
	out, err := github.PullApprove.Invoke(ctx, []byte(approveInput))
	if err != nil || out.(github.Review).State != "APPROVED" {
		t.Fatalf("approve: %v %+v", err, out)
	}
	if !slices.Equal(ctx.reads, []string{"github.pull.get GET " + pullPath}) || !slices.Equal(ctx.writes(), []string{"POST " + pullPath + "/reviews"}) {
		t.Errorf("reads %v, writes %v", ctx.reads, ctx.writes())
	}
	if b := string(ctx.sent[len(ctx.sent)-1].Body); b != `{"commit_id":"`+head+`","event":"APPROVE"}` {
		t.Errorf("review body %s", b)
	}
}

// TestReviewReadsAreDeclared: without a runtime that sends declared reads, the review sends nothing.
func TestReviewReadsAreDeclared(t *testing.T) {
	m := loadManifest(t)
	for id, op := range map[string]kit.AnyOp{"github.pull.approve": github.PullApprove, "github.pull.review.create": github.PullReviewCreate} {
		in := approveInput
		if id == "github.pull.review.create" {
			in = commentInput
		}
		stub := newStub(t, m, id, nil)
		np := plainCtx{stub}
		if _, err := op.RenderPreview(np, json.RawMessage(in)); !errors.Is(err, kit.ErrNoReader) {
			t.Errorf("%s preview without a reader: %v", id, err)
		}
		if _, err := op.Invoke(np, json.RawMessage(in)); !errors.Is(err, kit.ErrNoReader) || len(stub.sent) != 0 {
			t.Errorf("%s run without a reader: %v, sent %d", id, err, len(stub.sent))
		}
	}
}

// TestReviewReachesTheFake: an approval of the pull request that requests the account's review lands on the pinned
// head and answers the request (the search no longer finds it).
func TestReviewReachesTheFake(t *testing.T) {
	env := fakes.Start(t)
	m := loadManifest(t)
	tok := canary.GitHubPAT("reviewer")
	env.Tokens.Add(tok, fakes.Grant{Service: fakes.ServiceGitHub, Account: fakes.GitHubLogin, Scopes: []string{"repo"}, Expires: time.Now().Add(time.Hour)})
	in := `{"owner":"kelso-test","name":"site","number":2,"commit_id":"` + fakes.GitHubSitePullHead + `","body":"LGTM"}`
	if _, err := github.PullApprove.Invoke(fakeCtx(t, env, m, "github.pull.approve", tok), []byte(in)); err != nil {
		t.Fatal(err)
	}
	rs := env.GitHub.Reviews(fakes.GitHubOrg, fakes.GitHubPublicRepo, fakes.GitHubSitePull)
	if len(rs) != 1 || rs[0].State != "APPROVED" || rs[0].CommitID != fakes.GitHubSitePullHead || rs[0].Body != "LGTM" {
		t.Errorf("reviews %+v", rs)
	}
	out, err := github.SearchIssues.Invoke(fakeCtx(t, env, m, "github.search.issues", tok), []byte(`{"involvement":"review-requested"}`))
	if err != nil || len(out.(kit.Page[github.IssueSummary]).Items) != 0 {
		t.Errorf("review requests after the review: %v %+v", err, out)
	}
}

// TestApprovePreview: the approver sees the size of the change, the draft state and auto-merge, with a risk note
// when an approval may merge the pull request at once.
func TestApprovePreview(t *testing.T) {
	m := loadManifest(t)
	pull := pullJSON(`,"draft":true,"auto_merge":{"merge_method":"squash"},"user":{"login":"drive-by"},"commits":2,"changed_files":3,"additions":40,"deletions":5`)
	ctx := newStub(t, m, "github.pull.approve", route(map[string]*kit.Response{"GET " + pullPath: jsonResp(200, pull)}))
	pv, err := github.PullApprove.RenderPreview(ctx, []byte(approveInput))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Approve pull request kelso-test/widgets#3 at head 111111111111", "Size: 2 commits, 3 files changed, +40 −5", "Draft: yes", "Auto-merge: on"} {
		if !strings.Contains(pv.Text, want) {
			t.Errorf("preview lacks %q:\n%s", want, pv.Text)
		}
	}
	if !slices.Contains(pv.RiskNotes, "Auto-merge is on: approving may merge the pull request now.") || len(ctx.writes()) != 0 {
		t.Errorf("risk notes %v, writes %v", pv.RiskNotes, ctx.writes())
	}
}

// TestSearchBounds: GitHub's own bounds only. A page asks for at most 100 items, a cursor past GitHub's 1,000
// results is refused, a next page past them isn't offered, and a listing cut short by them is incomplete.
func TestSearchBounds(t *testing.T) {
	m := loadManifest(t)
	answer := func(body, link string) func(*kit.Prepared) *kit.Response {
		return func(*kit.Prepared) *kit.Response { return jsonResp(200, body, "Link", link) }
	}
	ctx := newStub(t, m, "github.search.issues", answer(`{"total_count":5,"items":[]}`, ""))
	if _, err := github.SearchIssues.Invoke(ctx, []byte(`{"involvement":"involves","limit":500}`)); err != nil || !strings.Contains(ctx.sent[0].RawQuery, "per_page=100") {
		t.Errorf("per_page: %v %s", err, ctx.sent[0].RawQuery)
	}
	for _, cur := range []string{"1001", "0", "x", "10000", "-1"} {
		ctx := newStub(t, m, "github.search.issues", nil)
		_, err := github.SearchIssues.Run(ctx, github.SearchIssuesIn{Involvement: "involves", PageInput: kit.PageInput{Cursor: cur}})
		if err == nil || len(ctx.sent) != 0 {
			t.Errorf("cursor %q: %v, sent %d", cur, err, len(ctx.sent))
		}
	}
	// A page that starts past GitHub's 1,000 results at the page size asked for is refused unsent.
	for _, c := range []struct {
		cursor string
		limit  int
	}{{"11", 100}, {"21", 50}, {"35", 30}} {
		ctx := newStub(t, m, "github.search.issues", nil)
		_, err := github.SearchIssues.Run(ctx, github.SearchIssuesIn{Involvement: "involves", PageInput: kit.PageInput{Cursor: c.cursor, Limit: c.limit}})
		if err == nil || len(ctx.sent) != 0 {
			t.Errorf("cursor %s at %d a page: %v, sent %d", c.cursor, c.limit, err, len(ctx.sent))
		}
	}
	item := `{"id":1,"number":1,"repository_url":"https://api.github.com/repos/a/b"}`
	// Page 10 of 100 a page ends GitHub's 1,000 results: no next even when GitHub offers one, incomplete.
	ctx = newStub(t, m, "github.search.issues", answer(`{"total_count":5000,"items":[`+item+`]}`, `<https://api.github.com/search/issues?page=11>; rel="next"`))
	out, err := github.SearchIssues.Run(ctx, github.SearchIssuesIn{Involvement: "involves", PageInput: kit.PageInput{Cursor: "10", Limit: 100}})
	if err != nil || out.Next != "" || out.Complete {
		t.Errorf("1,000 results: %v %+v", err, out)
	}
	// Page 10 of 50 a page is half way: page 11 follows (10 pages were the bound before 1.8.0).
	ctx = newStub(t, m, "github.search.issues", answer(`{"total_count":5000,"items":[`+item+`]}`, `<https://api.github.com/search/issues?page=11>; rel="next"`))
	out, err = github.SearchIssues.Run(ctx, github.SearchIssuesIn{Involvement: "involves", PageInput: kit.PageInput{Cursor: "10", Limit: 50}})
	if err != nil || out.Next != "11" {
		t.Errorf("page 10 of 50: %v %+v", err, out)
	}
	// Page 1000 of one item is GitHub's last.
	ctx = newStub(t, m, "github.search.issues", answer(`{"total_count":5000,"items":[`+item+`]}`, `<https://api.github.com/search/issues?page=1001>; rel="next"`))
	out, err = github.SearchIssues.Run(ctx, github.SearchIssuesIn{Involvement: "involves", PageInput: kit.PageInput{Cursor: "1000", Limit: 1}})
	if err != nil || out.Next != "" || out.Complete {
		t.Errorf("page 1000 of 1: %v %+v", err, out)
	}
	// GitHub's 1,000 cap: the last page has no next while total_count is larger.
	ctx = newStub(t, m, "github.search.issues", answer(`{"total_count":1500,"items":[`+item+`]}`, ""))
	out, err = github.SearchIssues.Run(ctx, github.SearchIssuesIn{Involvement: "involves", PageInput: kit.PageInput{Cursor: "10", Limit: 100}})
	if err != nil || out.Complete || !slices.Equal(out.Incomplete, kit.Incomplete{kit.IncompleteServiceCap}) {
		t.Errorf("1,000 cap: %v %+v", err, out)
	}
	// An item withheld on that last page, then the cap: both reasons, withheld first (the set's order), never
	// withheld alone, which would say every other item was listed.
	ctx = newStub(t, m, "github.search.issues", answer(`{"total_count":1500,"items":[{"id":2,"number":2,"repository_url":"https://api.github.com/orgs/a"},`+item+`]}`, ""))
	out, err = github.SearchIssues.Run(ctx, github.SearchIssuesIn{Involvement: "involves", PageInput: kit.PageInput{Cursor: "10", Limit: 100}})
	if err != nil || out.Complete || out.Omitted != 1 || len(out.Items) != 1 ||
		!slices.Equal(out.Incomplete, kit.Incomplete{kit.IncompleteWithheld, kit.IncompleteServiceCap}) {
		t.Errorf("withheld, then the 1,000 cap: %v %+v", err, out)
	}
	// A listing read to its end is complete.
	ctx = newStub(t, m, "github.search.issues", answer(`{"total_count":1,"items":[`+item+`]}`, ""))
	if out, err := github.SearchIssues.Invoke(ctx, []byte(`{"involvement":"involves"}`)); err != nil || !out.(kit.Page[github.IssueSummary]).Complete {
		t.Errorf("whole listing: %v %+v", err, out)
	}
}

// TestSearchRateLimits: GitHub's search limits answer rate_limited with GitHub's wait: the primary limit (403,
// X-RateLimit-Remaining 0, reset in 40 s), a secondary limit with Retry-After, and one named only in the message.
func TestSearchRateLimits(t *testing.T) {
	m := loadManifest(t)
	reset := strconv.FormatInt(stubNow.Add(40*time.Second).Unix(), 10)
	for _, tt := range []struct {
		resp *kit.Response
		wait int
	}{
		{jsonResp(403, `{"message":"API rate limit exceeded"}`, "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", reset), 40},
		{jsonResp(403, `{"message":"You have exceeded a secondary rate limit."}`, "Retry-After", "90"), 90},
		{jsonResp(429, `{"message":"Too many requests"}`, "Retry-After", "30"), 30},
		{jsonResp(403, `{"message":"You have exceeded a secondary rate limit."}`), kit.DefaultRetryAfter},
	} {
		ctx := newStub(t, m, "github.search.issues", func(*kit.Prepared) *kit.Response { return tt.resp })
		_, err := github.SearchIssues.Invoke(ctx, []byte(`{"involvement":"involves"}`))
		var se *kit.Error
		if !errors.As(err, &se) || se.Class != kit.ErrRateLimited || se.RetryAfter != tt.wait {
			t.Errorf("%d %s: %+v", tt.resp.Status, tt.resp.Body, err)
		}
	}
}
