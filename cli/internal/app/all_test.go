package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/cli/internal/output"
)

// pages is an op whose answers come in pages of two items; cursors are the number of the item they go on behind.
type pages struct {
	items  int
	resume bool // the last page gives one, as a long read's does
	inputs []map[string]any
	conns  []string
	ops    []string
	// before answers a request in place of the page when it returns something.
	before func(n int, input map[string]any) gen.CallOpResponseObject
}

func withPages(h *harness, p *pages) {
	withCatalog(h.g)
	op := &h.g.Catalog.Ops[0]
	op.Id, op.Version = "github.repo.activity.list", 3
	op.InputSchema = gen.JSONObject{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"name":         map[string]any{"type": "string"},
		"since":        map[string]any{"type": "string"},
		"until":        map[string]any{"type": "string"},
		"threads_from": map[string]any{"type": "string"},
		"resume":       map[string]any{"type": "string"},
		"all":          map[string]any{"type": "boolean"},
		"cursor":       map[string]any{"type": "string", "maxLength": 4096},
		"limit":        map[string]any{"type": "integer"},
	}}
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		in := *req.Body
		p.inputs, p.conns, p.ops = append(p.inputs, in), append(p.conns, req.Connection), append(p.ops, req.Op)
		if p.before != nil {
			if r := p.before(len(p.inputs), in); r != nil {
				return r
			}
		}
		return p.page(in)
	}
}

func (p *pages) page(in map[string]any) gen.CallOpResponseObject {
	from := 0
	for _, k := range []string{"resume", "cursor"} {
		if s, ok := in[k].(string); ok {
			from, _ = strconv.Atoi(strings.TrimPrefix(s, "at-"))
		}
	}
	to := min(from+2, p.items)
	items := []any{}
	for i := from; i < to; i++ {
		items = append(items, map[string]any{"id": strconv.Itoa(i), "text": "<b>\u202e"})
	}
	page := map[string]any{"items": items, "complete": to == p.items}
	if to < p.items {
		page["next"] = "at-" + strconv.Itoa(to)
	} else if p.resume {
		page["resume"], page["covered_until"] = "at-"+strconv.Itoa(to), "2026-12-01T00:00:00Z"
		page["not_covered"] = []any{map[string]any{"what": "deletions"}}
	}
	ok := okResult(page).(gen.CallOp200JSONResponse)
	ok.Account = &gen.CallAccount{Id: conID, Ref: "github@github-org"}
	return ok
}

func problemOf(code string, status int, after *int) gen.CallOpResponseObject {
	p := fakegw.Prob(code, status, "")
	p.RetryAfter = after
	return gen.CallOpdefaultApplicationProblemPlusJSONResponse{Body: p, StatusCode: status}
}

func linesOf(t *testing.T, out string) []string {
	t.Helper()
	var ids []string
	for l := range strings.Lines(out) {
		var it struct{ ID string }
		if err := json.Unmarshal([]byte(l), &it); err != nil || it.ID == "" {
			t.Fatalf("line %q is not an item: %v", l, err)
		}
		ids = append(ids, it.ID)
	}
	return ids
}

func idsFrom(from, to int) []string {
	var out []string
	for i := from; i < to; i++ {
		out = append(out, strconv.Itoa(i))
	}
	return out
}

// report is the last line of a read's stderr.
func report(t *testing.T, r result) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(r.err), "\n")
	var m struct{ Read map[string]any }
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &m); err != nil || m.Read == nil {
		t.Fatalf("stderr doesn't end with a report: %v\n%s", err, r.err)
	}
	return m.Read
}

// onlyNext is the only command in a next.
func onlyNext(t *testing.T, v any) []string {
	t.Helper()
	b, _ := json.Marshal(v)
	var next [][]string
	if err := json.Unmarshal(b, &next); err != nil || len(next) != 1 || len(next[0]) < 3 || next[0][0] != "kelso" {
		t.Fatalf("next is %s", b)
	}
	return next[0][1:]
}

func readFiles(t *testing.T, h *harness) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(h.dir, "read-*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// All pages come as one JSON item a line, with the same arguments, op version and account; stderr ends with a report, and
// nothing is left behind.
func TestAllReadsEveryPage(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 5}
	withPages(h, p)
	op := &h.g.Catalog.Ops[0]
	p.before = func(n int, _ map[string]any) gen.CallOpResponseObject {
		if n == 1 { // from the second page on, the account has to be named
			other := op.Connections[0]
			other.Connection, other.Label = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", label("github-other")
			op.Connections = append(op.Connections, other)
		}
		return nil
	}
	for _, args := range [][]string{
		{"github", "repo", "activity", "list", "name=api", "--all"},
		{"call", "github.repo.activity.list", "name=api", "--all"},
	} {
		p.inputs, p.conns, p.ops, op.Connections = nil, nil, nil, op.Connections[:1:1]
		r := h.run(args...)
		if r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.err)
		}
		if got := linesOf(t, r.out); !slices.Equal(got, idsFrom(0, 5)) {
			t.Errorf("items %v", got)
		}
		if strings.Contains(r.out, "\u202e") {
			t.Error("a format character reached stdout as it is")
		}
		if rep := report(t, r); rep["items"] != float64(5) || rep["pages"] != float64(3) || rep["complete"] != true || rep["next"] != nil {
			t.Errorf("report %v", rep)
		}
		for i, in := range p.inputs {
			if in["name"] != "api" || i > 0 && (p.conns[i] != conID || in["cursor"] != "at-"+strconv.Itoa(2*i)) ||
				!strings.HasSuffix(p.ops[i], "@3") {
				t.Errorf("request %d: %s on %q with %v", i, p.ops[i], p.conns[i], in)
			}
		}
		if files := readFiles(t, h); len(files) > 0 {
			t.Errorf("left behind: %v", files)
		}
	}
}

// An interrupted read goes on with the printed command, behind the last item that was written out.
func TestInterruptedReadGoesOn(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 7}
	withPages(h, p)
	p.before = func(n int, _ map[string]any) gen.CallOpResponseObject {
		if n == 3 {
			return problemOf("source_forbidden", 403, nil)
		}
		return nil
	}
	first := h.run("github", "repo", "activity", "list", "name=api", "--all", "--fields", "id")
	if first.code == 0 || !slices.Equal(linesOf(t, first.out), idsFrom(0, 4)) {
		t.Fatalf("exit %d with %s", first.code, first.out)
	}
	next := onlyNext(t, first.errJSON(t)["next"])
	if len(next) != 2 || next[0] != "continue" {
		t.Fatalf("next %v isn't short", next)
	}
	if !strings.Contains(first.err, "kelso continue "+next[1]+"\n") {
		t.Errorf("the command isn't named while the read runs, for one that is killed:\n%s", first.err)
	}
	for _, f := range readFiles(t, h) {
		if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", f, fi.Mode(), err)
		}
	}
	r := h.run(next...)
	if r.code != 0 || !slices.Equal(linesOf(t, r.out), idsFrom(4, 7)) || strings.Contains(r.out, "text") {
		t.Fatalf("exit %d with %s\n%s", r.code, r.out, r.err)
	}
	if in := p.inputs[3]; in["name"] != "api" || p.conns[3] != conID {
		t.Errorf("went on with %v on %q", in, p.conns[3])
	}
	if r := h.run(next...); r.code != 3 || len(readFiles(t, h)) > 0 {
		t.Errorf("a read that ended goes on: exit %d, files %v", r.code, readFiles(t, h))
	}
}

// What a page left out is in the report at the end, also when another command read that page: an answer that lost something
// never ends as complete. What comes after the end is a read of its own.
func TestReportIsAboutEveryPage(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 6, resume: true}
	withPages(h, p)
	p.before = func(n int, in map[string]any) gen.CallOpResponseObject {
		if n == 3 {
			return problemOf("source_forbidden", 403, nil)
		}
		r := p.page(in)
		if n <= 2 {
			page := r.(gen.CallOp200JSONResponse).Data.(map[string]any)
			page["omitted"], page["incomplete"] = 1, []any{"withheld"}
			page["partial"] = []any{"C1", "C" + strconv.Itoa(n)}
		}
		return r
	}
	first := h.run("github", "repo", "activity", "list", "--all")
	next := onlyNext(t, first.errJSON(t)["next"])
	rep := report(t, h.run(next...))
	b, _ := json.Marshal([]any{rep["items"], rep["pages"], rep["omitted"], rep["complete"], rep["incomplete"], rep["partial"], rep["not_covered"]})
	if want := `[6,3,2,false,["withheld"],["C1","C2"],[{"what":"deletions"}]]`; string(b) != want {
		t.Errorf("report %s, want %s", b, want)
	}
	p.items = 7
	if rep := report(t, h.run(next...)); rep["items"] != float64(1) || rep["complete"] != true || rep["partial"] != nil {
		t.Errorf("report of what came later: %v", rep)
	}
}

// brokenPipe fails from its second write on.
type brokenPipe struct {
	bytes.Buffer
	n int
}

func (b *brokenPipe) Write(p []byte) (int, error) {
	if b.n++; b.n > 1 {
		return 0, errors.New("broken pipe")
	}
	return b.Buffer.Write(p)
}

// A page that couldn't be written out comes again.
func TestReadGoesOnBehindWhatWasWritten(t *testing.T) {
	h := newHarness(t)
	h.login()
	withPages(h, &pages{items: 6})
	var out brokenPipe
	var errb bytes.Buffer
	env := h.env()
	code := Run(context.Background(), Env{Args: []string{"github", "repo", "activity", "list", "--all"}, Stdout: &out, Stderr: &errb,
		Getenv: func(k string) string { return env[k] }, HTTPClient: h.httpClient()})
	if code == 0 {
		t.Fatal("exit 0")
	}
	r := h.run(onlyNext(t, result{err: errb.String()}.errJSON(t)["next"])...)
	if got := append(linesOf(t, out.String()), linesOf(t, r.out)...); !slices.Equal(got, idsFrom(0, 6)) {
		t.Errorf("items %v", got)
	}
}

// A signal ends the read with the command that goes on, also in the middle of a wait.
func TestReadIsInterruptedWhileItWaits(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 6}
	withPages(h, p)
	after := 30
	p.before = func(n int, _ map[string]any) gen.CallOpResponseObject {
		if n == 2 {
			return problemOf("rate_limited", 429, &after)
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	var out, errb bytes.Buffer
	env := h.env()
	code := Run(ctx, Env{Args: []string{"github", "repo", "activity", "list", "--all"}, Stdout: &out, Stderr: &errb,
		Getenv: func(k string) string { return env[k] }, HTTPClient: h.httpClient(),
		Sleep: func(ctx context.Context, d time.Duration) error {
			if d != 30*time.Second {
				t.Errorf("waits %s", d)
			}
			cancel()
			return ctx.Err()
		}})
	e := result{err: errb.String()}.errJSON(t)
	if code != 1 || e["code"] != "cancelled" {
		t.Fatalf("exit %d, %v", code, e)
	}
	if r := h.run(onlyNext(t, e["next"])...); !slices.Equal(linesOf(t, r.out), idsFrom(2, 6)) {
		t.Errorf("went on with %s", r.out)
	}
}

// A read waits as often as it is told how long to. That doesn't use up the tries of a failure in passing, and one that stays
// ends the read.
func TestAllWaits(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 4}
	withPages(h, p)
	clock := h.fakeClock()
	h.g.Now, h.g.Checker.Now = clock.Now, clock.Now
	began, after := clock.Now(), 40
	p.before = func(n int, _ map[string]any) gen.CallOpResponseObject {
		if n > 1 && n <= 9 {
			return problemOf("rate_limited", 429, &after)
		}
		if n == 10 {
			return problemOf("broker_unavailable", 503, nil)
		}
		return nil
	}
	if r := h.run("github", "repo", "activity", "list", "--all"); r.code != 0 || !slices.Equal(linesOf(t, r.out), idsFrom(0, 4)) {
		t.Fatalf("exit %d with %s\n%s", r.code, r.out, r.err)
	}
	if d := clock.Now().Sub(began); d < 8*40*time.Second || d > 9*40*time.Second {
		t.Errorf("waited %s", d)
	}
	for _, c := range []struct {
		code   string
		status int
		asked  int
	}{{"broker_unavailable", 503, pageTries}, {"policy_denied", 403, 1}, {"floor_denied", 403, 1}, {"taint_denied", 403, 1}, {"unknown_outcome", 502, 1}} {
		p.inputs = nil
		p.before = func(n int, _ map[string]any) gen.CallOpResponseObject {
			if n > 1 {
				return problemOf(c.code, c.status, &after)
			}
			return nil
		}
		r := h.run("github", "repo", "activity", "list", "--all")
		if r.code == 0 || len(p.inputs) != 1+c.asked {
			t.Errorf("%s: exit %d after %d requests", c.code, r.code, len(p.inputs))
		}
		if next := r.errJSON(t)["next"]; (next == nil) != strings.HasSuffix(c.code, "_denied") {
			t.Errorf("%s: next %v", c.code, next)
		}
	}
}

// After a read that ends with a resume, the same command gives what came since, again and again.
func TestContinueReadsWhatCameSince(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 3, resume: true}
	withPages(h, p)
	r := h.run("github", "repo", "activity", "list", "name=api", "since=2026-11-01T00:00:00Z", "--all")
	rep := report(t, r)
	if gaps, _ := rep["not_covered"].([]any); r.code != 0 || len(gaps) != 1 || rep["covered_until"] == nil || rep["resume"] != nil {
		t.Fatalf("exit %d, report %v", r.code, rep)
	}
	next := onlyNext(t, rep["next"])
	for _, more := range []int{0, 5} {
		from := p.items
		p.items += more
		r := h.run(next...)
		if r.code != 0 || !slices.Equal(linesOf(t, r.out), idsFrom(from, p.items)) {
			t.Fatalf("exit %d with %q, want %d items from %d", r.code, r.out, more, from)
		}
		if got := onlyNext(t, report(t, r)["next"]); !slices.Equal(got, next) {
			t.Errorf("another command: %v", got)
		}
	}
	if in := p.inputs[2]; in["since"] != nil || in["resume"] != "at-3" || in["name"] != "api" {
		t.Errorf("went on with %v", in)
	}
}

// A page that asks stops the read with exit 5 and nothing on stdout. Once a person approved, the approved call's own page is
// taken, not asked for again. A refusal offers no way on.
func TestReadGoesOnAfterAnApproval(t *testing.T) {
	const id = "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	h := newHarness(t)
	h.login()
	p := &pages{items: 4}
	withPages(h, p)
	h.g.Approvals = map[string]*gen.Approval{id: {Id: id, Status: gen.ApprovalStatusPending, Summary: "Read acme/api"}}
	p.before = func(n int, _ map[string]any) gen.CallOpResponseObject {
		if n == 1 {
			held := gen.CallOp202JSONResponse{Status: gen.ApprovalRequiredStatusApprovalRequired}
			held.Approval.Id, held.Approval.Summary = id, "Read acme/api"
			return held
		}
		return nil
	}
	r := h.run("github", "repo", "activity", "list", "name=api", "--all")
	if r.code != 5 || r.out != "" {
		t.Fatalf("exit %d with %q", r.code, r.out)
	}
	next := onlyNext(t, r.errJSON(t)["next"])
	if next[len(next)-1] != "--wait" {
		t.Errorf("next %v doesn't wait", next)
	}
	if r := h.run(next[:2]...); r.code != 5 || len(p.inputs) != 1 {
		t.Fatalf("while it is pending: exit %d after %d requests", r.code, len(p.inputs))
	}
	page := p.page(map[string]any{}).(gen.CallOp200JSONResponse)
	res := gen.CallResult(page)
	executed := gen.ApprovalWait{Approval: gen.Approval{Id: id, Status: gen.ApprovalStatusExecuted}, Result: &res}
	h.g.WaitResult = map[string]gen.ApprovalWait{id: executed}
	if r := h.run(next...); r.code != 0 || !slices.Equal(linesOf(t, r.out), idsFrom(0, 4)) || len(p.inputs) != 2 {
		t.Fatalf("after the approval: exit %d with %q after %d requests\n%s", r.code, r.out, len(p.inputs), r.err)
	}

	p.inputs = nil
	h.g.WaitResult = map[string]gen.ApprovalWait{id: {Approval: gen.Approval{Id: id, Status: gen.ApprovalStatusDenied}}}
	if r := h.run("github", "repo", "activity", "list", "name=api", "--all", "--wait"); r.code != 4 || r.out != "" || r.errJSON(t)["next"] != nil {
		t.Errorf("denied: exit %d with %q\n%s", r.code, r.out, r.err)
	}
}

// held makes every page ask, each time with another approval. w is what each comes to, once decide is called or, with now,
// at once.
func (p *pages) held(h *harness, w gen.ApprovalWait, now bool) (decide func()) {
	h.g.Approvals, h.g.WaitResult = map[string]*gen.Approval{}, map[string]gen.ApprovalWait{}
	decided := map[string]gen.ApprovalWait{}
	if now {
		h.g.WaitResult = decided
	}
	p.before = func(n int, _ map[string]any) gen.CallOpResponseObject {
		id := "apr_" + strings.Repeat("a", 25) + string(rune('a'+n))
		w.Approval.Id = id
		h.g.Approvals[id], decided[id] = &gen.Approval{Id: id, Status: gen.ApprovalStatusPending}, w
		a := gen.CallOp202JSONResponse{Status: gen.ApprovalRequiredStatusApprovalRequired}
		a.Approval.Id = id
		return a
	}
	return func() { h.g.WaitResult = decided }
}

// A person who approved a page is asked once by a command, also when the approved call fails in passing. Only somebody who
// goes on with the read asks again.
func TestAFailedApprovedPageIsAskedForOnce(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 4}
	withPages(h, p)
	for _, code := range []string{"transient", "broker_unavailable", "rate_limited"} {
		p.inputs = nil
		failed := gen.ApprovalWait{Approval: gen.Approval{Status: gen.ApprovalStatusFailed, ResultCode: &code}}
		p.held(h, failed, true)
		r := h.run("github", "repo", "activity", "list", "--all", "--wait")
		if r.code != 7 || len(p.inputs) != 1 {
			t.Errorf("%s with --wait: exit %d after %d approvals\n%s", code, r.code, len(p.inputs), r.err)
		}
		if next := onlyNext(t, r.errJSON(t)["next"]); next[0] != "continue" {
			t.Errorf("%s: next %v", code, next)
		}

		p.inputs = nil
		decide := p.held(h, failed, false)
		first := h.run("github", "repo", "activity", "list", "--all")
		if first.code != 5 {
			t.Fatalf("%s: exit %d", code, first.code)
		}
		next := onlyNext(t, first.errJSON(t)["next"])
		decide()
		if r := h.run(next[:2]...); r.code != 7 || len(p.inputs) != 1 {
			t.Errorf("%s when going on: exit %d after %d approvals", code, r.code, len(p.inputs))
		}
	}
}

// An approved page that the gateway no longer keeps is asked for again, and stderr says why.
func TestAnApprovedPageThatIsNoLongerKept(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 4}
	withPages(h, p)
	decide := p.held(h, gen.ApprovalWait{Approval: gen.Approval{Status: gen.ApprovalStatusExecuted}}, false)
	first := h.run("github", "repo", "activity", "list", "--all")
	next := onlyNext(t, first.errJSON(t)["next"])
	decide()
	r := h.run(next[:2]...)
	if len(p.inputs) != 2 || !strings.Contains(r.err, "no longer kept") {
		t.Errorf("exit %d after %d requests\n%s", r.code, len(p.inputs), r.err)
	}
}

// writer is a function as an io.Writer.
type writer func(p []byte) (int, error)

func (w writer) Write(p []byte) (int, error) { return w(p) }

func (h *harness) runTo(stdout, stderr writer, args ...string) int {
	env := h.env()
	return Run(context.Background(), Env{Args: args, Stdout: stdout, Stderr: stderr,
		Getenv: func(k string) string { return env[k] }, HTTPClient: h.httpClient()})
}

// A full disk is a failure of its own, not a gateway that doesn't answer.
func TestAllOnAFullDisk(t *testing.T) {
	h := newHarness(t)
	h.login()
	withPages(h, &pages{items: 4})
	var errb bytes.Buffer
	code := h.runTo(func([]byte) (int, error) {
		return 0, &os.PathError{Op: "write", Path: "/dev/stdout", Err: syscall.ENOSPC}
	}, errb.Write, "github", "repo", "activity", "list", "--all")
	if e := (result{err: errb.String()}).errJSON(t); code != 1 || e["code"] != "io" || e["hint"] != nil {
		t.Errorf("exit %d, %v", code, e)
	}
}

// The report is out before what the pages said is forgotten, so a command killed in between loses nothing of it.
func TestReportComesBeforeItIsForgotten(t *testing.T) {
	h := newHarness(t)
	h.login()
	withPages(h, &pages{items: 4, resume: true})
	st, seen := config.Store{Dir: h.dir}, false
	code := h.runTo(func(p []byte) (int, error) { return len(p), nil }, func(p []byte) (int, error) {
		if strings.Contains(string(p), `{"read":`) {
			seen = true
			files := readFiles(t, h)
			id := strings.TrimPrefix(strings.Split(filepath.Base(files[0]), ".")[0], "read-")
			if r, err := st.LoadRead(id); err != nil || r.Said.Pages != 1 || r.Cursor != "at-2" {
				t.Errorf("at the report the read is at %+v, %v", r, err)
			}
		}
		return len(p), nil
	}, "github", "repo", "activity", "list", "--all")
	if code != 0 || !seen {
		t.Errorf("exit %d, report seen: %v", code, seen)
	}
}

// A long read says on stderr how far it is.
func TestAllSaysHowFarItIs(t *testing.T) {
	h := newHarness(t)
	h.login()
	withPages(h, &pages{items: 2*2*progressPages + 2})
	r := h.run("github", "repo", "activity", "list", "--all")
	if n := strings.Count(r.err, "pages so far"); r.code != 0 || n != 2 || !strings.Contains(r.err, "200 pages so far, 400 items") {
		t.Errorf("exit %d, %d lines\n%s", r.code, n, r.err)
	}
}

// What can't go with --all is refused before anything is sent, and an input named all keeps a flag.
func TestAllIsForReadsWithPages(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 1}
	withPages(h, p)
	for _, flag := range []string{"--plain", "--envelope", "--dry-run", "--idempotency-key=k"} {
		if r := h.run("github", "repo", "activity", "list", "--all", flag); r.code != 2 || r.out != "" {
			t.Errorf("%s: exit %d with %q", flag, r.code, r.out)
		}
	}
	if len(p.inputs) > 0 {
		t.Fatalf("%d requests", len(p.inputs))
	}
	if r := h.run("github", "repo", "activity", "list", "--in-all"); r.code != 0 || p.inputs[0]["all"] != true {
		t.Errorf("exit %d with %v: %s", r.code, p.inputs, r.err)
	}
	withCatalog(h.g)
	for _, args := range [][]string{{"github", "issue", "get", "repo=acme/api", "number=1", "--all"},
		{"call", "github.issue.get", "repo=acme/api", "number=1", "--all"}} {
		if r := h.run(args...); r.code != 2 {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
}

// Two commands never go on with one read at the same time, and an id is never a path.
func TestContinueRefusals(t *testing.T) {
	h := newHarness(t)
	h.login()
	withPages(h, &pages{items: 1})
	st := config.Store{Dir: h.dir}
	if err := st.SaveRead(&config.Read{ID: "abcdefgh", Op: "github.repo.activity.list@3", Input: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	unlock, err := st.LockRead(context.Background(), "abcdefgh")
	if err != nil {
		t.Fatal(err)
	}
	if r := h.run("continue", "abcdefgh"); r.code != 7 || r.errJSON(t)["code"] != "read_in_use" {
		t.Errorf("exit %d: %s", r.code, r.err)
	}
	unlock()
	// What an id must not name is there, so only the check of the id refuses it.
	if err := st.SaveRead(&config.Read{ID: "config", Op: "github.repo.activity.list@3", Input: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(h.dir, "read-x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(h.dir, "read-abcdefgh.json"), filepath.Join(h.dir, "abcdefgh.json")); err != nil {
		t.Fatal(err)
	}
	for id, file := range map[string]string{"config": "read-config.json", "x/../abcdefgh": "abcdefgh.json"} {
		if r := h.run("continue", id); r.code != 3 {
			t.Errorf("%s: exit %d", id, r.code)
		}
		if _, err := os.Stat(filepath.Join(h.dir, file)); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	if r := h.run("continue", "zzzzzzzz"); r.code != 3 {
		t.Errorf("an unknown read: exit %d", r.code)
	}
}

// A terminal report must show the fixed end and effective thread scope, not only an enum without its date.
func TestAllReadShowsThreadWindow(t *testing.T) {
	for _, mode := range []output.Mode{output.JSON, output.Table} {
		var stderr bytes.Buffer
		inv := &invocation{env: Env{Stderr: &stderr, StdoutTTY: true}, mode: mode}
		r := &allRead{}
		last := map[string]any{"complete": false, "until": "2026-12-01T00:00:00Z", "threads_from": "2026-09-01T00:00:00Z"}
		if err := inv.reportRead(r, last); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stderr.String(), "2026-09-01T00:00:00Z") || !strings.Contains(stderr.String(), "2026-12-01T00:00:00Z") {
			t.Fatalf("window absent: %s", stderr.String())
		}
	}
}

// A completed read's resume carries its thread option; the next read gets a new end instead of repeating the old window.
func TestContinueStartsANewWindowFromResume(t *testing.T) {
	h := newHarness(t)
	h.login()
	p := &pages{items: 3, resume: true}
	withPages(h, p)
	p.before = func(_ int, in map[string]any) gen.CallOpResponseObject {
		if in["resume"] != nil {
			for _, k := range []string{"since", "until", "threads_from"} {
				if in[k] != nil {
					return problemOf("invalid_input", 400, nil)
				}
			}
		} else {
			for _, k := range []string{"since", "until", "threads_from"} {
				if in[k] == nil {
					return problemOf("invalid_input", 400, nil)
				}
			}
		}
		return nil
	}
	r := h.run("github", "repo", "activity", "list", "name=api", "since=2026-11-01T00:00:00Z", "until=2026-12-01T00:00:00Z", "threads_from=2026-08-01T00:00:00Z", "--all")
	if r.code != 0 {
		t.Fatalf("initial: %d %s", r.code, r.err)
	}
	next := onlyNext(t, report(t, r)["next"])
	p.items = 4
	r = h.run(next...)
	if r.code != 0 || !slices.Equal(linesOf(t, r.out), []string{"3"}) {
		t.Fatalf("next window: %d %s %s", r.code, r.out, r.err)
	}
}
