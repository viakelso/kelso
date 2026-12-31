package github_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/kit/longread"
	"viakelso.com/kelso/pkg/manifest"
)

const activityRepo = "activity"

// activityFake is a repository of the fake as conformance.RunLongRead writes into it. The items at the top are of kinds, in
// turn; what is below one is a review of a pull request and a comment on anything else.
type activityFake struct {
	env   *fakes.Env
	repo  *fakes.GitHubActivity
	kinds []string
	tops  int
	kind  map[int64]string
	below map[int64][]int64
}

func (a *activityFake) Backend() *conformance.Backend {
	return &conformance.Backend{Client: a.env.Client(), Credential: fakes.GitHubToken}
}

func (a *activityFake) Write(parent string, at time.Time, size int) conformance.LongReadItem {
	if parent == "" {
		kind := a.kinds[a.tops%len(a.kinds)]
		a.tops++
		id := a.repo.Write(kind, 0, at, size)
		a.kind[id] = kind
		return conformance.LongReadItem{ID: strconv.FormatInt(id, 10)}
	}
	on := fakeID(parent)
	kind, of := fakes.GitHubWriteComment, int64(0)
	switch a.kind[on] {
	case fakes.GitHubWritePull:
		kind, of = fakes.GitHubWriteReview, on
	case fakes.GitHubWriteIssue:
		of = on
	}
	id := a.repo.Write(kind, of, at, size)
	a.below[on] = append(a.below[on], id)
	return conformance.LongReadItem{ID: strconv.FormatInt(id, 10)}
}

func (a *activityFake) Edit(id string, at time.Time) { a.repo.Edit(fakeID(id), at) }

func (a *activityFake) Versions() map[string]conformance.LongReadVersion {
	out := map[string]conformance.LongReadVersion{}
	for id, v := range a.repo.Changed() {
		at, _ := time.Parse(time.RFC3339, v)
		out[strconv.FormatInt(id, 10)] = conformance.LongReadVersion{Version: v, At: at}
	}
	return out
}

func (a *activityFake) Remove(id string) {
	a.repo.Remove(fakeID(id))
	for _, b := range a.below[fakeID(id)] {
		a.repo.Remove(b)
	}
}

func fakeID(id string) int64 {
	n, _ := strconv.ParseInt(id, 10, 64)
	return n
}

// TestLongRead runs without the sign that reviews may be missing, so a review the read loses is found.
func TestLongRead(t *testing.T) {
	mixed := []string{fakes.GitHubWritePull, fakes.GitHubWriteIssue, fakes.GitHubWriteComment, fakes.GitHubWriteReviewComment}
	for name, c := range map[string]struct {
		kinds []string
		other bool // since leaves out its own second, and items of one second come in the opposite order
		page  int  // GitHub gives no more items in one answer, whatever it is asked for
	}{
		"pull requests":      {kinds: mixed[:1]},
		"every kind":         {kinds: mixed},
		"other ways to list": {kinds: mixed, other: true},
		"short pages":        {kinds: mixed, page: 30},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := fakes.Start(t)
			env.GitHub.SetSinceExclusive(c.other)
			env.GitHub.SetNewestFirst(c.other)
			env.GitHub.SetIssuePage(c.page)
			conformance.RunLongRead(t, conformance.LongRead{
				Manifest: loadManifest(t), Op: github.ProvenRepoActivityList,
				Place: map[string]any{"owner": fakes.GitHubOrg, "name": activityRepo},
				Other: map[string]any{"owner": fakes.GitHubOrg, "name": "other"},
				New: func() conformance.LongReadService {
					return &activityFake{env: env, repo: env.GitHub.Activity(activityRepo), kinds: c.kinds, kind: map[int64]string{},
						below: map[int64][]int64{}}
				},
				Excused: func(_ time.Time, gaps []longread.Gap, it conformance.LongReadItem) bool {
					return slices.ContainsFunc(gaps, func(g longread.Gap) bool {
						return g.What == longread.GapReviews && (len(g.IDs) == 0 || slices.Contains(g.IDs, it.Parent))
					})
				},
			})
		})
	}
}

// activityReads reads a repository of the fake, with a clock of its own.
type activityReads struct {
	t    *testing.T
	op   kit.AnyOp
	m    manifest.Manifest
	env  *fakes.Env
	repo *fakes.GitHubActivity
	now  time.Time
	// before is called before each request, answer with each answer's body.
	before func()
	answer func([]byte) []byte
}

func (r *activityReads) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.before != nil {
		r.before()
	}
	resp, err := r.env.Client().Transport.RoundTrip(req)
	if err != nil || r.answer == nil {
		return resp, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	body = r.answer(body)
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	resp.Header.Del("Content-Length")
	return resp, nil
}

func readActivity(t *testing.T, op kit.AnyOp) *activityReads {
	t.Helper()
	env := fakes.Start(t)
	return &activityReads{t: t, op: op, m: loadManifest(t), env: env, repo: env.GitHub.Activity(activityRepo),
		now: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
}

// limitAnswers makes answers over n bytes too large to read.
func (r *activityReads) limitAnswers(n int64) {
	limits := manifest.Limits{}
	if r.m.Limits != nil {
		limits = *r.m.Limits
	}
	limits.MaxResponseBytes = n
	r.m.Limits = &limits
}

func (r *activityReads) page(since time.Time, cursor string, limit int) longread.Output {
	r.t.Helper()
	in, _ := json.Marshal(map[string]any{"owner": fakes.GitHubOrg, "name": activityRepo, "since": since.Format(time.RFC3339),
		"limit": limit, "cursor": cursor})
	i := slices.IndexFunc(r.m.Ops, func(o manifest.Op) bool { return o.ID == r.op.Definition().ID })
	ctx := conformance.NewCtx(context.Background(), r.m, r.m.Ops[i], kit.Connection{ID: "con_x"},
		&conformance.Backend{Client: &http.Client{Transport: r}, Credential: fakes.GitHubToken}, r.now)
	v, err := r.op.Invoke(ctx, in)
	if err != nil {
		r.t.Fatal(err)
	}
	out, ok := v.(longread.Output)
	if !ok {
		r.t.Fatalf("output %T", v)
	}
	return out
}

// rest reads from cursor to the end and returns the items and the last page. between is called before each page.
func (r *activityReads) rest(since time.Time, cursor string, limit int, between func()) ([]longread.Item, longread.Output) {
	r.t.Helper()
	var items []longread.Item
	for range 200 {
		if between != nil {
			between()
		}
		out := r.page(since, cursor, limit)
		items = append(items, out.Items...)
		if cursor = out.Next; cursor == "" {
			return items, out
		}
	}
	r.t.Fatal("the read doesn't end")
	return nil, longread.Output{}
}

func gapOf(out longread.Output, what string) *longread.Gap {
	if i := slices.IndexFunc(out.NotCovered, func(g longread.Gap) bool { return g.What == what }); i >= 0 {
		return &out.NotCovered[i]
	}
	return nil
}

func given(items []longread.Item, id int64) int {
	n := 0
	for _, it := range items {
		if it.ID == strconv.FormatInt(id, 10) {
			n++
		}
	}
	return n
}

// Whether a review moves its pull request's time isn't documented, so an answer without the pull request says too that
// reviews may be missing: of any pull request.
func TestActivitySaysThatReviewsMayBeMissing(t *testing.T) {
	r := readActivity(t, github.RepoActivityList)
	since := r.now.Add(-time.Hour)
	if g := gapOf(r.page(since, "", 10), longread.GapReviews); g == nil || g.IDs != nil {
		t.Errorf("an empty repository: %+v", g)
	}
	r.repo.Write(fakes.GitHubWritePull, 0, since, 10)
	r.repo.Write(fakes.GitHubWritePull, 0, since, 10)
	first := r.page(since, "", 1)
	for i, out := range []longread.Output{first, r.page(since, first.Next, 1)} {
		if g := gapOf(out, longread.GapReviews); g == nil || g.IDs != nil {
			t.Errorf("page %d: %+v", i+1, g)
		}
	}
}

// Each kind of item has its own type, and names the issue or pull request it is about.
func TestActivityItems(t *testing.T) {
	r := readActivity(t, github.ProvenRepoActivityList)
	at := r.now.Add(-time.Hour)
	issue := r.repo.Write(fakes.GitHubWriteIssue, 0, at, 10)
	pull := r.repo.Write(fakes.GitHubWritePull, 0, at, 10)
	comment := r.repo.Write(fakes.GitHubWriteComment, pull, at, 10)
	line := r.repo.Write(fakes.GitHubWriteReviewComment, pull, at, 10)
	review := r.repo.Write(fakes.GitHubWriteReview, pull, at, 10)
	draft := r.repo.Write(fakes.GitHubWriteDraft, pull, at, 10)
	items, last := r.rest(at, "", 100, nil)
	pullID := strconv.FormatInt(pull, 10)
	want := []struct {
		id                 int64
		typ, kind, parent  string
		number             int
		versioned, hasText bool
	}{
		{issue, github.ItemIssue, "issue", "", 1, true, true},
		{pull, github.ItemIssue, "pull", "", 2, true, true},
		{review, github.ItemReview, "review", pullID, 2, false, true},
		{comment, github.ItemComment, "comment", "", 2, true, true},
		{line, github.ItemReviewComment, "review_comment", "", 2, true, true},
	}
	if len(items) != len(want) || given(items, draft) != 0 || !last.Complete || last.Omitted != 0 {
		t.Fatalf("items %+v, %+v", items, last.PageState)
	}
	for i, w := range want {
		it := items[i]
		if it.ID != strconv.FormatInt(w.id, 10) || it.Type != w.typ || it.Kind != w.kind || it.Parent != w.parent ||
			it.Number != w.number || (it.Version != "") != w.versioned || (it.Text != "") != w.hasText || it.Author != fakes.GitHubOtherLogin {
			t.Errorf("item %d: %+v, want %+v", i, it, w)
		}
	}
}

// Old reviews are looked through in large answers, each with the last review of the one before in it.
func TestActivityLooksThroughOldReviews(t *testing.T) {
	r := readActivity(t, github.ProvenRepoActivityList)
	since := r.now.Add(-time.Hour)
	pull := r.repo.Write(fakes.GitHubWritePull, 0, since.Add(-24*time.Hour), 10)
	for range 2000 {
		r.repo.Write(fakes.GitHubWriteReview, pull, since.Add(-time.Hour), 10)
	}
	var ids []int64
	for range 3 {
		ids = append(ids, r.repo.Write(fakes.GitHubWriteReview, pull, since.Add(time.Minute), 10))
	}
	items, last := r.rest(since, "", 100, nil)
	for _, id := range ids {
		if given(items, id) != 1 {
			t.Errorf("review %d came %d times", id, given(items, id))
		}
	}
	if n := len(r.env.Requests(fakes.HostGitHubAPI)); len(items) != 4 || n > 30 || gapOf(last, longread.GapReviews) != nil {
		t.Errorf("%d items in %d requests, %+v", len(items), n, last.NotCovered)
	}
}

// Reviews before the last one looked at disappear: once, and they are looked through again; each time, and the answer
// names the pull request.
func TestActivityReviewsShift(t *testing.T) {
	for _, always := range []bool{false, true} {
		r := readActivity(t, github.ProvenRepoActivityList)
		since := r.now.Add(-time.Hour)
		pull := r.repo.Write(fakes.GitHubWritePull, 0, since, 10)
		var ids []int64
		for range 40 {
			ids = append(ids, r.repo.Write(fakes.GitHubWriteReview, pull, since, 10))
		}
		pages, gone := 0, 0
		items, last := r.rest(since, "", 5, func() {
			if pages++; pages == 3 || always && pages > 3 && gone < 5 {
				r.repo.Remove(ids[gone])
				gone++
			}
		})
		g := gapOf(last, longread.GapReviews)
		if signed := g != nil && slices.Equal(g.IDs, []string{strconv.FormatInt(pull, 10)}); signed != always || g != nil && !always {
			t.Errorf("always %v: the sign is %+v", always, g)
		}
		if always {
			continue
		}
		for _, id := range ids[gone:] {
			if given(items, id) == 0 {
				t.Errorf("review %d is missing", id)
			}
		}
	}
}

// More items in one second than one answer holds are gone through by number, which the answer says.
func TestActivitySaysSameSecond(t *testing.T) {
	r := readActivity(t, github.ProvenRepoActivityList)
	at := r.now.Add(-time.Hour)
	for range 250 {
		r.repo.Write(fakes.GitHubWriteIssue, 0, at, 10)
	}
	r.repo.Write(fakes.GitHubWriteIssue, 0, at.Add(time.Minute), 10)
	items, last := r.rest(at, "", 100, nil)
	if g := gapOf(last, longread.GapSameSecond); len(items) != 251 || g == nil || !g.Time.Equal(at) {
		t.Errorf("%d items, the sign is %+v", len(items), g)
	}
}

// A full answer may end in the middle of a second, whose items come in no order of their ids: the rest of them isn't
// skipped, and needs no sign.
func TestActivityAnswerEndsWithinASecond(t *testing.T) {
	r := readActivity(t, github.ProvenRepoActivityList)
	r.env.GitHub.SetNewestFirst(true)
	at := r.now.Add(-time.Hour)
	for range 95 {
		r.repo.Write(fakes.GitHubWriteIssue, 0, at, 10)
	}
	for range 10 {
		r.repo.Write(fakes.GitHubWriteIssue, 0, at.Add(time.Minute), 10)
	}
	items, last := r.rest(at, "", 100, nil)
	if len(items) != 105 || gapOf(last, longread.GapSameSecond) != nil {
		t.Errorf("%d items, %+v", len(items), last.NotCovered)
	}
}

// An item newer than the tolerance is given, and moves the position past others that GitHub may show late. So the read
// answers for no later time than when it saw that item, however long it goes on.
func TestActivityCoversNoMoreThanItSaw(t *testing.T) {
	r := readActivity(t, github.ProvenRepoActivityList)
	since := r.now.Add(-time.Hour)
	for range 2 {
		r.repo.Write(fakes.GitHubWriteIssue, 0, r.now.Add(-10*time.Second), 10)
	}
	first := r.page(since, "", 1)
	want := r.now.Add(-longread.Tolerance)
	r.now = r.now.Add(time.Hour)
	if _, last := r.rest(since, first.Next, 1, nil); len(first.Items) != 1 || !last.CoveredUntil.Equal(want) {
		t.Errorf("%d items, covered until %s, want %s", len(first.Items), last.CoveredUntil, want)
	}
}

// An issue without a time of its last change is counted as withheld wherever it stands in the answer, the first one too.
func TestActivityCountsAnItemWithoutATime(t *testing.T) {
	for at := range 3 {
		r := readActivity(t, github.ProvenRepoActivityList)
		since := r.now.Add(-time.Hour)
		ids := make([]int64, 3)
		for i := range ids {
			ids[i] = r.repo.Write(fakes.GitHubWriteIssue, 0, since.Add(time.Duration(i+1)*time.Minute), 10)
		}
		r.answer = func(body []byte) []byte {
			var list []map[string]any
			if json.Unmarshal(body, &list) != nil {
				return body
			}
			for _, is := range list {
				if id, ok := is["id"].(float64); ok && int64(id) == ids[at] {
					delete(is, "updated_at")
				}
			}
			out, err := json.Marshal(list)
			if err != nil {
				t.Error(err)
			}
			return out
		}
		items, last := r.rest(since, "", 100, nil)
		if len(items) != 2 || given(items, ids[at]) != 0 || last.Omitted != 1 || last.Complete || !last.Incomplete.Has(kit.IncompleteWithheld) {
			t.Errorf("number %d without a time: %d items, %+v", at, len(items), last.PageState)
		}
	}
}

// Behind an item too large to read the list is gone through by number. When that item changes, everything moves up, and the
// one behind it may be missed. Then the answer names a time from which a new read finds it.
func TestActivitySignsWhatAWalkMayMiss(t *testing.T) {
	for _, c := range []struct{ first, last bool }{{true, true}, {false, true}, {true, false}, {false, false}} {
		missed := 0
		for change := 1; change <= 60; change++ {
			r := readActivity(t, github.ProvenRepoActivityList)
			r.limitAnswers(64 << 10)
			since := r.now.Add(-time.Hour)
			if c.first { // something before the large item
				r.repo.Write(fakes.GitHubWriteIssue, 0, since, 10)
			}
			huge := r.repo.Write(fakes.GitHubWriteIssue, 0, since.Add(5*time.Second), 100<<10)
			next, nextAt := r.repo.Write(fakes.GitHubWriteIssue, 0, since.Add(10*time.Second), 10), since.Add(10*time.Second)
			if c.last { // something behind the one that may be missed
				r.repo.Write(fakes.GitHubWriteIssue, 0, since.Add(20*time.Second), 10)
			}
			n := 0
			r.before = func() {
				if n++; n == change {
					r.repo.Edit(huge, r.now.Add(-10*time.Minute))
				}
			}
			items, last := r.rest(since, "", 1, nil)
			if given(items, next) > 0 {
				continue
			}
			missed++
			if g := gapOf(last, longread.GapSameSecond); g == nil || g.Time.After(nextAt) {
				t.Errorf("%+v, a change before request %d: the issue behind is missing, the sign is %+v", c, change, g)
			}
		}
		if missed == 0 {
			t.Errorf("%+v: no change made the read miss anything, so this shows nothing", c)
		}
	}
}

// GitHub may give fewer items than asked for, with more behind them. Going through a second or a pull request's reviews by
// number then counts what came, also where some answers have to be smaller still, before or after the first short one.
func TestActivityReadsShortPages(t *testing.T) {
	for _, large := range []int{0, 40, 125} {
		readShortPages(t, large)
	}
}

// readShortPages reads a second of issues, of which five from number large on are large, and a pull request's reviews.
func readShortPages(t *testing.T, large int) {
	t.Helper()
	r := readActivity(t, github.ProvenRepoActivityList)
	r.env.GitHub.SetIssuePage(30)
	r.limitAnswers(64 << 10)
	at := r.now.Add(-time.Hour)
	var ids []int64
	for i := range 130 {
		size := 10
		if i >= large && i < large+5 {
			size = 15 << 10
		}
		ids = append(ids, r.repo.Write(fakes.GitHubWriteIssue, 0, at, size))
	}
	pull := r.repo.Write(fakes.GitHubWritePull, 0, at.Add(time.Minute), 10)
	for range 130 {
		ids = append(ids, r.repo.Write(fakes.GitHubWriteReview, pull, at.Add(time.Minute), 10))
	}
	for _, limit := range []int{7, 20, 100} {
		items, last := r.rest(at, "", limit, nil)
		for _, id := range append(slices.Clone(ids), pull) {
			if given(items, id) != 1 {
				t.Errorf("large from %d, %d a page: item %d came %d times", large, limit, id, given(items, id))
			}
		}
		if g := gapOf(last, longread.GapReviews); g != nil {
			t.Errorf("large from %d, %d a page: %+v", large, limit, g)
		}
	}
}

// Items that GitHub counts on a page and doesn't show don't stop a read either.
func TestActivityReadsPagesWithHoles(t *testing.T) {
	r := readActivity(t, github.ProvenRepoActivityList)
	at := r.now.Add(-time.Hour)
	var ids []int64
	for range 250 {
		ids = append(ids, r.repo.Write(fakes.GitHubWriteIssue, 0, at, 10))
	}
	hidden := map[int64]bool{}
	for i := 3; i < len(ids); i += 11 {
		hidden[ids[i]] = true
	}
	r.answer = func(body []byte) []byte {
		var list []map[string]any
		if json.Unmarshal(body, &list) != nil {
			return body
		}
		list = slices.DeleteFunc(list, func(is map[string]any) bool { id, _ := is["id"].(float64); return hidden[int64(id)] })
		out, err := json.Marshal(list)
		if err != nil {
			t.Error(err)
		}
		return out
	}
	items, _ := r.rest(at, "", 100, nil)
	for _, id := range ids {
		if !hidden[id] && given(items, id) == 0 {
			t.Errorf("item %d is missing", id)
		}
	}
}
