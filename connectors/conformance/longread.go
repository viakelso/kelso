package conformance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/kit/longread"
	"viakelso.com/kelso/pkg/manifest"
)

// LongRead is a long read under test (39 Another connector).
type LongRead struct {
	Manifest manifest.Manifest
	Op       kit.AnyOp
	// Place is the op's input that names the fake's place, Other that of another place.
	Place, Other map[string]any
	// Option is the name of the op's option that a read from resume keeps (longread.Reader.OptionName), and Value one that
	// may be chosen; "" for an op without one.
	Option, Value string
	// New returns the service with an empty place.
	New func() LongReadService
	// Excused reports whether a sign of the read says that it, a thing the read didn't give, may be missing.
	Excused func(since time.Time, gaps []longread.Gap, it LongReadItem) bool
}

// LongReadService is a fake of the service, with one place that the suite changes between any two requests.
type LongReadService interface {
	Backend() *Backend
	// Write adds an item of size bytes of text, below parent ("" for none).
	Write(parent string, at time.Time, size int) LongReadItem
	// Edit changes an item's text.
	Edit(id string, at time.Time)
	// Remove deletes an item and everything below it.
	Remove(id string)
	// Versions returns, by id, the version that the op would give each item now, and when that one was made. It leaves out
	// items without versions.
	Versions() map[string]LongReadVersion
}

// LongReadVersion is a version of an item and the time of the change that made it.
type LongReadVersion struct {
	Version string
	At      time.Time
}

// LongReadItem is an item of the fake: ID and Parent are ids as the op gives them.
type LongReadItem struct {
	ID, Parent string
	At         time.Time
	ParentAt   time.Time
}

// RunLongRead checks what holds for every long read: nothing is skipped without a sign while the place changes, a page
// keeps its bounds and moves on, a failed page changes nothing, and signs reach the last page.
func RunLongRead(t *testing.T, lr LongRead) {
	t.Helper()
	for _, c := range longReadChecks {
		t.Run(c.name, func(t *testing.T) {
			for _, p := range c.run(lr) {
				t.Error(p)
			}
		})
	}
}

var longReadChecks = []struct {
	name string
	run  func(LongRead) []string
}{
	{"changes", LongRead.checkChanges},
	{"small threads", LongRead.checkSmallThreads},
	{"cut thread", LongRead.checkCutThread},
	{"equal times", LongRead.checkEqualTimes},
	{"too large", LongRead.checkTooLarge},
	{"failed page", LongRead.checkFailedPage},
	{"rate limited", LongRead.checkRateLimited},
	{"input", LongRead.checkInput},
	{"approval", LongRead.checkApproval},
}

// checkApproval checks what one approval for the whole read stands on: the mark, and what the approver is told.
func (lr LongRead) checkApproval() []string {
	r := lr.start()
	since := longReadEpoch.Add(-time.Hour)
	in := with(lr.Place, "since", since.Format(time.RFC3339))
	if lr.Option != "" {
		in[lr.Option] = lr.Value
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return []string{err.Error()}
	}
	id := lr.Op.Definition().ID
	i := slices.IndexFunc(lr.Manifest.Ops, func(o manifest.Op) bool { return o.ID == id })
	if i < 0 || !lr.Manifest.Ops[i].LongRead || !lr.Manifest.Ops[i].Background {
		return []string{id + " is not marked long_read and background in the manifest"}
	}
	ctx := NewCtx(context.Background(), lr.Manifest, lr.Manifest.Ops[i], kit.Connection{ID: "con_x"}, r.svc.Backend(), r.now)
	p, err := lr.Op.RenderPreview(ctx, raw)
	if err != nil {
		return []string{"preview: " + err.Error()}
	}
	if at := since.Format(time.RFC3339); p.Names["place"] == "" || p.Names["since"] != at || !strings.Contains(p.Text, at) {
		r.fail("the approver isn't told the place and since: %+v", p)
	}
	if lr.Option != "" && (p.Names[lr.Option] != lr.Value || !strings.Contains(p.Text, lr.Option+" "+lr.Value)) {
		r.fail("the approver isn't told the option %s: %+v", lr.Option, p)
	}
	return r.problems
}

// longReadEpoch is when the fake's first items are written.
var longReadEpoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// longReadRun is one read of a fresh service.
type longReadRun struct {
	lr       LongRead
	svc      LongReadService
	now      time.Time
	items    []LongReadItem // what is there now
	problems []string
	huge     []string // the ids of items too large to read

	// before is called before each request of a page with its number; an answer it returns takes the service's place.
	before func(n int) *http.Response
	sent   int
}

func (lr LongRead) start() *longReadRun {
	return &longReadRun{lr: lr, svc: lr.New(), now: longReadEpoch}
}

func (r *longReadRun) fail(format string, args ...any) {
	if len(r.problems) < 10 {
		r.problems = append(r.problems, fmt.Sprintf(format, args...))
	}
}

func (r *longReadRun) write(parent LongReadItem, size int) LongReadItem {
	r.now = r.now.Add(time.Second)
	return r.writeNow(parent, size)
}

// writeNow writes at the time of the item before it.
func (r *longReadRun) writeNow(parent LongReadItem, size int) LongReadItem {
	it := r.svc.Write(parent.ID, r.now, size)
	it.Parent, it.ParentAt, it.At = parent.ID, parent.At, r.now
	r.items = append(r.items, it)
	return it
}

func (r *longReadRun) remove(id string) {
	r.svc.Remove(id)
	r.items = slices.DeleteFunc(r.items, func(it LongReadItem) bool { return it.ID == id || it.Parent == id })
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func answer(status int, header http.Header) *http.Response {
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader([]byte("{}")))}
}

// page reads one page.
func (r *longReadRun) page(in map[string]any) (longread.Output, error) {
	b := *r.svc.Backend()
	c := *b.Client
	next := c.Transport
	c.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		r.sent++
		if r.before != nil {
			if resp := r.before(r.sent); resp != nil {
				return resp, nil
			}
		}
		return next.RoundTrip(req)
	})
	b.Client = &c
	id := r.lr.Op.Definition().ID
	i := slices.IndexFunc(r.lr.Manifest.Ops, func(o manifest.Op) bool { return o.ID == id })
	if i < 0 {
		return longread.Output{}, errors.New(id + " is not in the manifest")
	}
	r.sent = 0
	ctx := NewCtx(context.Background(), r.lr.Manifest, r.lr.Manifest.Ops[i], kit.Connection{ID: "con_x"}, &b, r.now)
	raw, err := json.Marshal(in)
	if err != nil {
		return longread.Output{}, err
	}
	v, err := r.lr.Op.Invoke(ctx, raw)
	if r.sent > longread.MaxRequests {
		r.fail("a page sent %d requests, at most %d are allowed", r.sent, longread.MaxRequests)
	}
	if err != nil {
		return longread.Output{}, err
	}
	var out longread.Output
	if raw, err = json.Marshal(v); err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}

func with(in map[string]any, kv ...any) map[string]any {
	out := maps.Clone(in)
	for ; len(kv) > 1; kv = kv[2:] {
		out[kv[0].(string)] = kv[1]
	}
	return out
}

// follow reads from the first page to the last and returns every page. A page that fails is asked for again.
func (r *longReadRun) follow(in map[string]any, limit int) []longread.Output {
	var pages []longread.Output
	in = with(in, "limit", limit)
	for tries := 0; ; {
		out, err := r.page(in)
		if err != nil {
			if tries++; tries > 3 {
				r.fail("page %d: %v", len(pages)+1, err)
				return pages
			}
			continue
		}
		tries = 0
		r.checkPage(pages, out, limit)
		pages = append(pages, out)
		if out.Next == "" {
			return pages
		}
		if out.Next == in["cursor"] {
			r.fail("page %d didn't move the position on", len(pages))
			return pages
		}
		if len(pages) > 5000 {
			r.fail("the read doesn't end")
			return pages
		}
		in["cursor"] = out.Next
	}
}

func (r *longReadRun) checkPage(before []longread.Output, out longread.Output, limit int) {
	n := len(before) + 1
	if len(out.Items) > limit {
		r.fail("page %d has %d items, the limit is %d", n, len(out.Items), limit)
	}
	if last := out.Next == ""; last != (out.Resume != "") || last != !out.CoveredUntil.IsZero() {
		r.fail("page %d: resume and covered_until belong on the last page, and only there", n)
	}
	if out.Next == "" && out.Continues != "" {
		r.fail("page %d is the last one and says that %s goes on", n, out.Continues)
	}
	if !out.CoveredUntil.IsZero() && (out.CoveredUntil.Before(out.Since) ||
		out.CoveredUntil.After(r.now.Add(-longread.Tolerance)) && !out.CoveredUntil.Equal(out.Since)) {
		r.fail("page %d: covered_until %s, with since %s and the clock at %s", n, out.CoveredUntil, out.Since, r.now)
	}
	if n == 1 {
		return
	}
	prev := before[n-2]
	for _, g := range prev.NotCovered {
		if !slices.ContainsFunc(out.NotCovered, func(o longread.Gap) bool { return o.What == g.What }) {
			r.fail("page %d lost the sign %s of the page before", n, g.What)
		}
	}
	for _, reason := range prev.Incomplete {
		if !out.Incomplete.Has(reason) {
			r.fail("page %d lost the reason %s of the page before", n, reason)
		}
	}
}

// missing reports the items that were there the whole time, were written within the read, and are neither on a page
// nor excused by a sign, and those whose last change within the read is neither.
func (r *longReadRun) missing(there []LongReadItem, pages []longread.Output) {
	if len(pages) == 0 {
		return
	}
	given := map[string]bool{}
	for _, p := range pages {
		for _, it := range p.Items {
			given[it.ID] = true
		}
	}
	since, last := pages[0].Since, pages[len(pages)-1]
	excused := func(it LongReadItem) bool {
		return slices.Contains(r.huge, it.ID) || r.lr.Excused != nil && r.lr.Excused(since, last.NotCovered, it)
	}
	versions := r.svc.Versions()
	for _, it := range r.items {
		v, ok := versions[it.ID]
		if !ok || v.At.Before(since) || v.At.After(last.CoveredUntil) || excused(it) {
			continue
		}
		if !slices.ContainsFunc(pages, func(p longread.Output) bool {
			return slices.ContainsFunc(p.Items, func(g longread.Item) bool { return g.ID == it.ID && g.Version == v.Version })
		}) {
			r.fail("%s (below %q) changed at %s, and neither that version nor a sign was given", it.ID, it.Parent, v.At.Format(time.RFC3339))
		}
	}
	for _, it := range there {
		if it.At.Before(since) || it.At.After(last.CoveredUntil) || given[it.ID] ||
			!slices.ContainsFunc(r.items, func(o LongReadItem) bool { return o.ID == it.ID }) {
			continue
		}
		if !excused(it) {
			r.fail("%s (below %q, written %s) is missing, and no sign says so", it.ID, it.Parent, it.At.Format(time.RFC3339))
		}
	}
}

// choices is a sequence of numbers that is the same for the same seed.
type choices struct{ seed, n uint64 }

func (c *choices) below(n int) int {
	c.n++
	h := sha256.Sum256(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, c.seed), c.n))
	return int(binary.BigEndian.Uint32(h[:]) % uint32(n)) //nolint:gosec // n is small and positive
}

// change does one thing somebody else could do in the place.
func (r *longReadRun) change(c *choices) {
	var tops []LongReadItem
	for _, it := range r.items {
		if it.Parent == "" {
			tops = append(tops, it)
		}
	}
	switch k := c.below(6); {
	case k == 0 || len(tops) == 0:
		r.write(LongReadItem{}, 10)
	case k <= 2:
		r.write(tops[c.below(len(tops))], 10)
	case k == 3:
		r.now = r.now.Add(time.Second)
		r.svc.Edit(r.items[c.below(len(r.items))].ID, r.now)
	default:
		r.remove(r.items[c.below(len(r.items))].ID)
	}
}

// checkChanges reads a place that changes between requests, then reads on from resume.
func (lr LongRead) checkChanges() []string {
	for seed := range uint64(60) {
		r, c := lr.start(), &choices{seed: seed}
		for range 40 {
			if len(r.items) > 0 && c.below(5) == 0 {
				r.now = r.now.Add(time.Duration(c.below(90)) * time.Second)
			}
			r.change(c)
		}
		since := longReadEpoch
		if c.below(2) == 0 {
			since = since.Add(time.Duration(c.below(30)) * time.Second)
		}
		r.now = r.now.Add(10 * time.Minute)
		// A read that also gives what changes meanwhile has no end while a place changes faster than it is read (39), so
		// the changes stop after a while.
		requests := 0
		r.before = func(int) *http.Response {
			if requests++; requests > 1000 {
				return nil
			}
			for range c.below(3) {
				r.change(c)
			}
			return nil
		}
		there := slices.Clone(r.items)
		first := r.follow(with(lr.Place, "since", since.Format(time.RFC3339)), 1+c.below(8))
		r.missing(there, first)
		if len(r.problems) == 0 {
			r.now = r.now.Add(5 * time.Minute)
			there = slices.Clone(r.items)
			second := r.follow(with(lr.Place, "resume", first[len(first)-1].Resume), 1+c.below(8))
			if len(second) > 0 && !second[0].Since.Equal(first[len(first)-1].CoveredUntil) {
				r.fail("a read from resume begins at %s, the one before ended at %s", second[0].Since, first[len(first)-1].CoveredUntil)
			}
			r.missing(there, second)
		}
		if len(r.problems) > 0 {
			return append([]string{"seed " + strconv.FormatUint(seed, 10)}, r.problems...)
		}
	}
	return nil
}

// checkSmallThreads: many threads of one reply take a request each, so a page is over long before it is full.
func (lr LongRead) checkSmallThreads() []string {
	r := lr.start()
	for range 300 {
		r.write(r.write(LongReadItem{}, 10), 10)
	}
	r.now = r.now.Add(10 * time.Minute)
	r.missing(r.items, r.follow(with(lr.Place, "since", longReadEpoch.Format(time.RFC3339)), longread.MaxLimit))
	return r.problems
}

// checkCutThread: a thread longer than a page goes on in the next one, which begins with the rest of it.
func (lr LongRead) checkCutThread() []string {
	r := lr.start()
	parent := r.write(LongReadItem{}, 10)
	for range 57 {
		r.write(parent, 10)
	}
	r.write(LongReadItem{}, 10)
	r.now = r.now.Add(10 * time.Minute)
	pages := r.follow(with(lr.Place, "since", longReadEpoch.Format(time.RFC3339)), 10)
	r.missing(r.items, pages)
	cut := 0
	for i, p := range pages {
		if p.Continues == "" {
			continue
		}
		cut++
		if p.Continues != parent.ID {
			r.fail("page %d continues %s, not %s", i+1, p.Continues, parent.ID)
		}
		if i+1 < len(pages) && len(pages[i+1].Items) > 0 && pages[i+1].Items[0].Parent != parent.ID {
			r.fail("page %d doesn't begin with the rest of the thread", i+2)
		}
	}
	if cut < 5 {
		r.fail("a thread of 57 replies, 10 items a page, was cut %d times", cut)
	}
	seen := map[string]bool{}
	for _, p := range pages {
		for _, it := range p.Items {
			if seen[it.ID] {
				r.fail("%s came twice, though nothing changed", it.ID)
			}
			seen[it.ID] = true
		}
	}
	return r.problems
}

// checkEqualTimes: a page ends between items of the same time, at the top and in a thread. The groups are of a few items
// and of more than a service gives in one answer.
func (lr LongRead) checkEqualTimes() []string {
	var problems []string
	for _, c := range []struct{ group, limit int }{{3, 1}, {4, 3}, {130, 7}} {
		r := lr.start()
		parent := r.write(LongReadItem{}, 10)
		for _, below := range []LongReadItem{{}, parent} {
			r.now = r.now.Add(time.Second)
			for range c.group {
				r.writeNow(below, 10)
			}
		}
		r.write(LongReadItem{}, 10)
		r.now = r.now.Add(10 * time.Minute)
		r.missing(r.items, r.follow(with(lr.Place, "since", longReadEpoch.Format(time.RFC3339)), c.limit))
		for _, p := range r.problems {
			problems = append(problems, fmt.Sprintf("%d items of one time, %d a page: %s", c.group, c.limit, p))
		}
	}
	return problems
}

// checkTooLarge: an item over the response limit is left out with a sign, and everything else is read.
func (lr LongRead) checkTooLarge() []string {
	limits := manifest.Limits{}
	if lr.Manifest.Limits != nil {
		limits = *lr.Manifest.Limits
	}
	limits.MaxResponseBytes = 64 << 10
	lr.Manifest.Limits = &limits
	r := lr.start()
	for i := range 30 {
		top := r.write(LongReadItem{}, 3000)
		if i == 12 {
			r.huge = append(r.huge, r.write(LongReadItem{}, 100<<10).ID, r.write(top, 100<<10).ID)
		}
		if i == 14 {
			r.huge = append(r.huge, r.write(LongReadItem{}, 100<<10).ID, r.write(LongReadItem{}, 100<<10).ID)
		}
		r.write(top, 10)
	}
	r.now = r.now.Add(10 * time.Minute)
	pages := r.follow(with(lr.Place, "since", longReadEpoch.Format(time.RFC3339)), 20)
	r.missing(r.items, pages)
	omitted := 0
	for _, p := range pages {
		omitted += p.Omitted
	}
	if omitted != len(r.huge) {
		r.fail("%d items are too large, the pages count %d", len(r.huge), omitted)
	}
	if len(pages) > 0 {
		last := pages[len(pages)-1]
		if last.Complete || !last.Incomplete.Has(kit.IncompleteWithheld) ||
			!slices.ContainsFunc(last.NotCovered, func(g longread.Gap) bool { return g.What == longread.GapTooLarge && !g.Time.IsZero() }) {
			r.fail("the last page doesn't say that items were too large: %+v %+v", last.PageState, last.NotCovered)
		}
	}
	return r.problems
}

// checkFailedPage: a page that fails gives nothing, and the same cursor gives the whole page afterwards.
func (lr LongRead) checkFailedPage() []string {
	r := lr.start()
	for range 12 {
		top := r.write(LongReadItem{}, 10)
		r.write(top, 10)
		r.write(top, 10)
	}
	r.now = r.now.Add(10 * time.Minute)
	in := with(lr.Place, "since", longReadEpoch.Format(time.RFC3339), "limit", 10)
	for n := 1; n <= 2; n++ {
		want, err := r.page(in)
		if err != nil {
			r.fail("page %d: %v", n, err)
			return r.problems
		}
		requests := r.sent
		check := func(what string, class kit.ErrorClass, before func(int) *http.Response) {
			r.before = before
			_, err := r.page(in)
			var se *kit.Error
			if !errors.As(err, &se) || se.Class != class {
				r.fail("page %d, %s: %v, want an error of class %s", n, what, err, class)
			}
			r.before = nil
			if again, err := r.page(in); err != nil || !samePage(want, again) {
				r.fail("page %d after %s isn't the page it was: %v", n, what, err)
			}
		}
		for at := 1; at <= requests; at++ {
			check("a failure at request "+strconv.Itoa(at), kit.ErrTransient, func(i int) *http.Response {
				if i == at {
					return answer(http.StatusBadGateway, nil)
				}
				return nil
			})
		}
		// One request answered so may be a thread that is gone; all of them are the place.
		check("the place gone", kit.ErrNotFound, func(int) *http.Response { return answer(http.StatusNotFound, nil) })
		in = with(in, "cursor", want.Next)
	}
	return r.problems
}

func samePage(a, b longread.Output) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// checkRateLimited: an empty budget ends a page with what it has, and refuses a page that has nothing.
func (lr LongRead) checkRateLimited() []string {
	r := lr.start()
	for range 25 {
		r.write(r.write(LongReadItem{}, 10), 10)
	}
	r.now = r.now.Add(10 * time.Minute)
	in := with(lr.Place, "since", longReadEpoch.Format(time.RFC3339))
	at := 1
	r.before = func(i int) *http.Response {
		if i < at {
			return nil
		}
		return answer(http.StatusTooManyRequests, http.Header{"Retry-After": {"7"}})
	}
	_, err := r.page(in)
	var se *kit.Error
	if !errors.As(err, &se) || se.Class != kit.ErrRateLimited || se.RetryAfter != 7 {
		r.fail("no room for the first request: %v, want rate_limited with the wait", err)
	}
	at = 5
	pages := r.follow(in, 50)
	r.missing(r.items, pages)
	if len(pages) < 2 || len(pages[0].Items) == 0 {
		r.fail("a page whose budget ran out after 4 requests gave nothing")
	}
	return r.problems
}

// checkInput: an empty place, and input that is refused before anything is sent.
func (lr LongRead) checkInput() []string {
	r := lr.start()
	r.now = r.now.Add(time.Hour)
	since := longReadEpoch.Format(time.RFC3339)
	pages := r.follow(with(lr.Place, "since", since), 10)
	if len(pages) != 1 || pages[0].Resume == "" {
		r.fail("an empty place: %+v", pages)
		return r.problems
	}
	signs := func(o longread.Output) string {
		var w []string
		for _, g := range o.NotCovered {
			w = append(w, g.What)
		}
		return strings.Join(w, " ")
	}
	resume := pages[0].Resume
	again := r.follow(with(lr.Place, "resume", resume), 10)
	if len(again) != 1 || signs(again[0]) != signs(pages[0]) {
		r.fail("not_covered of an empty read %q, of one from its resume %+v", signs(pages[0]), again)
	}
	for _, c := range []struct {
		name string
		in   map[string]any
		code problem.Code
	}{
		{"neither since nor resume", lr.Place, problem.InvalidInput},
		{"since and resume", with(lr.Place, "since", since, "resume", resume), problem.InvalidInput},
		{"a since in the future", with(lr.Place, "since", r.now.Add(time.Hour).Format(time.RFC3339)), problem.InvalidInput},
		{"the resume of another place", with(lr.Other, "resume", resume), problem.CursorInvalid},
		{"a changed resume", with(lr.Place, "resume", resume[:len(resume)-2]), problem.CursorInvalid},
	} {
		_, err := r.page(c.in)
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != c.code || r.sent != 0 {
			r.fail("%s: %v after %d requests, want %s and nothing sent", c.name, err, r.sent, c.code)
		}
	}
	return r.problems
}
