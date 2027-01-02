package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// Reading all pages of an op (24 All pages): one JSON item a line on stdout, everything else on stderr. The position is
// saved after a page is written out, so a read that breaks off repeats items at worst and never leaves one out.

var allFlag = argv.Flag{Name: "all", Field: "_all", Kind: argv.Bool,
	Help: "read every page: one JSON item a line, waiting when told to; an interrupted read goes on with `kelso continue`"}

func init() {
	register(&command{
		name:     "continue",
		summary:  "Go on with a read of all pages (--all): where it was interrupted, or with what came since it ended",
		examples: []string{"kelso continue k7f3q2ma", "kelso continue k7f3q2ma --wait"},
		spec: argv.Spec{Args: []argv.Arg{{Name: "read", Required: true}}, Flags: []argv.Flag{
			{Name: "wait", Field: "_wait", Kind: argv.Bool, Help: "if held for approval, wait for the decision and go on"},
			{Name: "timeout", Field: "_timeout", Kind: argv.String, Help: "how long --wait waits (Go duration, default 10m)"},
		}},
		run: runContinue,
	})
}

// pagedRead reports whether op is a read that gives its answer in pages.
func pagedRead(op *api.CatalogOp) bool {
	props, _ := op.InputSchema["properties"].(map[string]any)
	return op.Kind == api.CatalogOpKindRead && props["cursor"] != nil
}

// withAllFlag adds --all to an op with pages; an input field of that name gets the flag --in-all.
func withAllFlag(op *api.CatalogOp, spec argv.Spec) argv.Spec {
	if !pagedRead(op) {
		return spec
	}
	for i, f := range spec.Flags {
		if f.Name == allFlag.Name {
			spec.Flags[i].Name = "in-" + f.Name
		}
	}
	spec.Flags = append(spec.Flags, allFlag)
	return spec
}

// allRead is a read of all pages under way.
type allRead struct {
	config.Read
	store config.Store
	// saved is set once `kelso continue` can go on with it.
	saved bool
	// next is the command that goes on with it.
	next []string

	begun     bool // this command has read a page
	announced bool
	warned    bool
}

// callAll reads every page of op.
func (inv *invocation) callAll(ctx context.Context, op *api.CatalogOp, conn string, input map[string]any) error {
	if !pagedRead(op) {
		return clierr.Usage(output.Clean(op.Id) + " has no pages, so --all doesn't apply to it")
	}
	for _, f := range []struct{ field, name string }{{"_plain", "--plain"}, {"_envelope", "--envelope"}, {"_dry_run", "--dry-run"},
		{"_idempotency_key", "--idempotency-key"}, {"_out", "--out"}} {
		if inv.res.Set[f.field] {
			return clierr.Usage("--all prints one JSON item a line and makes a call for each page; leave out " + f.name)
		}
	}
	if err := validateInput(op, input); err != nil {
		return err
	}
	store, err := inv.configStore()
	if err != nil {
		return err
	}
	store.SweepReads(inv.env.Now())
	r := &allRead{store: store, Read: config.Read{ID: config.NewReadID(), Op: fmt.Sprintf("%s@%d", op.Id, op.Version),
		Connection: conn, Fields: inv.fields}}
	r.Cursor, _ = input["cursor"].(string)
	r.Input = maps.Clone(input)
	delete(r.Input, "cursor")
	unlock, err := store.LockRead(ctx, r.ID)
	if err != nil {
		return err
	}
	defer unlock()
	defer func() {
		if _, err := store.LoadRead(r.ID); errors.Is(err, fs.ErrNotExist) {
			_ = store.RemoveRead(r.ID) // the lock's file
		}
	}()
	return inv.readAll(ctx, r)
}

func runContinue(ctx context.Context, inv *invocation) error {
	if inv.flag("_plain") {
		return clierr.Usage("a read of all pages prints one JSON item a line; leave out --plain")
	}
	store, err := inv.configStore()
	if err != nil {
		return err
	}
	id := inv.str("read")
	unlock, err := store.LockRead(ctx, id)
	if errors.Is(err, config.ErrReadBusy) {
		return clierr.New("read_in_use", clierr.ExitRetry, "another command goes on with this read now", "wait until it has ended")
	}
	var saved *config.Read
	if err == nil {
		defer unlock()
		saved, err = store.LoadRead(id)
	}
	if errors.Is(err, fs.ErrNotExist) {
		if unlock != nil {
			_ = store.RemoveRead(id) // the lock's file
		}
		return clierr.New("not_found", clierr.ExitNotFound, "this profile remembers no read "+output.Clean(id),
			"it has ended, was another profile's, or is over 30 days old; begin again with --all")
	}
	if err != nil {
		return configError(err)
	}
	if len(inv.fields) > 0 {
		saved.Fields = inv.fields
	}
	return inv.readAll(ctx, &allRead{Read: *saved, store: store, saved: true})
}

func (inv *invocation) readAll(ctx context.Context, r *allRead) error {
	inv.reading = r
	r.next = []string{"kelso", "continue", r.ID}
	for _, f := range []string{"profile", "folder"} {
		if v := inv.str("_" + f); v != "" {
			r.next = append(r.next, "--"+f, v)
		}
	}
	n := 0
	for {
		res, err := inv.nextPage(ctx, r)
		if err != nil {
			return err
		}
		page, _ := res.Data.(map[string]any)
		items, ok := page["items"].([]any)
		if !ok {
			return clierr.New("internal", clierr.ExitOther, "the answer has no items", "")
		}
		if !r.begun {
			r.begun = true
			inv.noteAccount(ctx, res.Account, false)
		}
		inv.noteScreening(res.Screening)
		if err := inv.writeItems(items, r.Fields); err != nil {
			return err
		}
		r.add(page, len(items))
		if res.Account != nil {
			r.Connection = res.Account.Id // a cursor is bound to it
		}
		if r.Cursor, _ = page["next"].(string); r.Cursor != "" {
			r.save(inv)
			if !r.announced && r.saved {
				r.announced = true
				inv.note("reading all pages; if this is interrupted: %s", clierr.ShellQuote(r.next))
			}
			if n++; n%progressPages == 0 {
				inv.note("%d pages so far, %d items", r.Said.Pages, r.Said.Items)
			}
			continue
		}
		// The report first: what the pages said is forgotten with the next save, and a kill in between would lose it.
		resume, _ := page["resume"].(string)
		r.saved = resume != "" && !r.warned
		if err := inv.reportRead(r, page); err != nil {
			return err
		}
		if resume == "" {
			_ = r.store.RemoveRead(r.ID)
			return nil
		}
		// Resume supplies the next start and retained options; a completed window must not keep its old end.
		for _, key := range []string{"since", "until", "threads_from"} {
			delete(r.Input, key)
		}
		r.Input["resume"], r.Said = resume, config.Said{} // what comes later is a read of its own
		r.save(inv)
		return nil
	}
}

// save remembers the position; a read goes on without it, since only an interruption needs it.
func (r *allRead) save(inv *invocation) {
	if err := r.store.SaveRead(&r.Read); err != nil {
		if !r.warned {
			r.warned = true
			inv.note("warning: the position of this read can't be saved: %v", err)
		}
		return // an older position stays good: it repeats items
	}
	r.saved = true
}

// add notes what a page says beside its items.
func (r *allRead) add(page map[string]any, items int) {
	said := &r.Said
	said.Items += items
	said.Pages++
	if n, ok := page["omitted"].(float64); ok {
		said.Omitted += int(n)
	}
	for k, v := range page {
		list, ok := v.([]any)
		if !ok || k == "items" {
			continue
		}
		for _, x := range list {
			if s, ok := x.(string); ok && k == "incomplete" {
				if !slices.Contains(said.Incomplete, s) {
					said.Incomplete = append(said.Incomplete, s)
				}
				continue
			}
			b, err := json.Marshal(x)
			if err != nil || slices.Contains(said.Lists[k], string(b)) {
				continue
			}
			if said.Lists == nil {
				said.Lists = map[string][]string{}
			}
			said.Lists[k] = append(said.Lists[k], string(b))
		}
	}
}

// writeItems writes each item as one line of JSON, all of a page at once.
func (inv *invocation) writeItems(items []any, fields []string) error {
	var b strings.Builder
	for _, it := range items {
		line, err := json.Marshal(output.PickFields(it, fields))
		if err != nil {
			return err
		}
		b.Write(output.EscapeJSON(line))
		b.WriteByte('\n')
	}
	if b.Len() == 0 {
		return nil
	}
	if _, err := inv.env.Stdout.Write([]byte(clierr.Mask(b.String(), inv.secrets...))); err != nil {
		// In words of its own: the system's error for a full disk would pass for a network error, to be tried again.
		return clierr.New("io", clierr.ExitOther, "the items can't be written: "+output.Clean(err.Error()), "")
	}
	return nil
}

// After this many pages a line on stderr says how far the read is: also a service that never ends its pages is noticed.
const progressPages = 100

// Pages that fail in passing are asked for again this often in a row before the read stops.
const pageTries = 5

// nextPage asks for the page at the read's position, waiting where it is told to.
func (inv *invocation) nextPage(ctx context.Context, r *allRead) (*api.CallResult, error) {
	for tries := 1; ; tries++ {
		res, err := inv.askPage(ctx, r)
		if err == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			return nil, context.Canceled // whatever the request it cut off says
		}
		e := clierr.From(err)
		if e.Approval != "" {
			return nil, err // asking for the page again would ask a person again
		}
		wait := time.Second << (tries - 1)
		if e.RetryAfter != nil {
			wait = max(time.Second, time.Duration(*e.RetryAfter)*time.Second)
		}
		switch problem.Code(e.Code) {
		case problem.RateLimited, problem.AppLimitReached:
			if e.RetryAfter == nil && tries >= pageTries {
				return nil, err
			}
		case problem.BrokerUnavailable, problem.BrokerStoreUnavailable, problem.Transient, "unavailable", "timeout":
			if tries >= pageTries {
				return nil, err
			}
		default:
			return nil, err
		}
		why := e.Message
		if e.Detail != "" {
			why += " (" + e.Detail + ")"
		}
		inv.note("waiting %s: %s", wait.String(), why)
		if err := inv.env.Sleep(ctx, wait); err != nil {
			return nil, err
		}
		if e.RetryAfter != nil && (e.Code == string(problem.RateLimited) || e.Code == string(problem.AppLimitReached)) {
			tries = 0 // told how long to wait, however often
		}
	}
}

// askPage makes the call of a page, or takes it from the approval it waited for.
func (inv *invocation) askPage(ctx context.Context, r *allRead) (*api.CallResult, error) {
	if id := r.Approval; id != "" {
		res, err := inv.approvedPage(ctx, r, "")
		if res != nil || err != nil {
			return res, err
		}
		inv.note("the page that approval %s gave is no longer kept (it is for ten minutes); asking for it again", id)
	}
	input := maps.Clone(r.Input)
	if r.Cursor != "" {
		input["cursor"] = r.Cursor
	}
	resp, err := inv.postOp(ctx, r.Op, r.Connection, input, false)
	if err != nil {
		return nil, err
	}
	if resp.JSON202 == nil {
		if resp.JSON200 == nil {
			return nil, clierr.New("internal", clierr.ExitOther, "empty result", "")
		}
		return resp.JSON200, nil
	}
	held := resp.JSON202
	r.Approval = held.Approval.Id
	if held.Account != nil {
		r.Connection = held.Account.Id
	}
	r.save(inv)
	res, err := inv.approvedPage(ctx, r, held.Approval.Summary)
	if res == nil && err == nil {
		return nil, clierr.New("internal", clierr.ExitOther, "the approved page's result isn't kept", "")
	}
	return res, err
}

// approvedPage returns the page that an approval gave, nil when it isn't kept any more and has to be asked for again.
func (inv *invocation) approvedPage(ctx context.Context, r *allRead, summary string) (*api.CallResult, error) {
	id := r.Approval
	s, err := inv.open()
	if err != nil {
		return nil, err
	}
	var w *api.ApprovalWait
	if inv.flag("_wait") {
		d, err := inv.timeout(10 * time.Minute)
		if err != nil {
			return nil, err
		}
		inv.note("held for approval %s; waiting for your user's decision", id)
		wctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		if w, err = s.client.WaitApproval(wctx, id, 30); err != nil {
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				return nil, heldPage(id, summary)
			}
			return nil, err
		}
	} else {
		now := 0
		got, err := s.api().WaitApprovalWithResponse(ctx, id, &api.WaitApprovalParams{Timeout: &now})
		if err := check(got, err, http.StatusOK); err != nil {
			if clierr.From(err).Code == string(problem.NotFound) {
				r.Approval = ""
				return nil, nil //nolint:nilnil // gone: the page is asked for again
			}
			return nil, err
		}
		if w = got.JSON200; !kelso.TerminalApprovalStatus(kelso.CallStatus(w.Approval)) {
			return nil, heldPage(id, w.Approval.Summary)
		}
	}
	r.Approval = ""
	if kelso.CallStatus(w.Approval) == api.ApprovalStatusExecuted {
		return w.Result, nil
	}
	r.save(inv) // whoever goes on asks again
	if w.Approval.Status == api.ApprovalStatusFailed || w.Approval.Status == api.ApprovalStatusUnknown {
		code := "internal"
		if w.Approval.ResultCode != nil && *w.Approval.ResultCode != "" {
			code = *w.Approval.ResultCode
		}
		e := clierr.FromProblem(&kelso.Problem{Code: code, Approval: id})
		e.Message = "the approved page failed: " + approvalFailure(w.Approval)
		return nil, e
	}
	e := clierr.New("approval_"+string(w.Approval.Status), clierr.ExitDenied, "approval "+id+": "+string(w.Approval.Status), "")
	e.Approval = id
	r.saved = false // asking again would not change the decision
	return nil, e
}

func heldPage(id, summary string) error {
	e := clierr.New("approval_required", clierr.ExitApprovalPending, "the read waits for approval "+id+": "+summary,
		"your user decides in kelso; then go on with the command in next")
	e.Approval = id
	return e
}

// addContinue adds the command that goes on with an interrupted read to what an error says to do next.
func (inv *invocation) addContinue(e *clierr.Error) {
	r := inv.reading
	if r == nil || !r.saved {
		return
	}
	switch problem.Code(e.Code) {
	case problem.PolicyDenied, problem.FloorDenied, problem.TaintDenied, problem.CursorInvalid:
		return // the same command would be refused again
	}
	next := slices.Clone(r.next)
	if e.Exit == clierr.ExitApprovalPending {
		next = append(next, "--wait")
	}
	e.Next = append(e.Next, next)
}

// reportRead says on stderr what the read gave, what it can't show, and how to read on later. It is about all its
// pages, whichever command read them.
func (inv *invocation) reportRead(r *allRead, last map[string]any) error {
	said := r.Said
	complete, _ := last["complete"].(bool)
	complete = complete && len(said.Incomplete) == 0
	lists := map[string][]any{}
	for k, entries := range said.Lists {
		for _, e := range entries {
			var v any
			if err := json.Unmarshal([]byte(e), &v); err == nil {
				lists[k] = append(lists[k], v)
			}
		}
	}
	if inv.mode == output.JSON || !inv.env.StdoutTTY {
		rep := map[string]any{}
		for k, v := range last {
			if k != "items" && k != "resume" && k != "next" {
				rep[k] = v
			}
		}
		for k, v := range lists {
			rep[k] = v
		}
		rep["items"], rep["pages"], rep["complete"] = said.Items, said.Pages, complete
		if len(said.Incomplete) > 0 {
			rep["incomplete"] = said.Incomplete
		}
		if said.Omitted > 0 {
			rep["omitted"] = said.Omitted
		}
		if r.saved {
			rep["next"] = [][]string{r.next}
		}
		b, err := json.Marshal(map[string]any{"read": rep})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(inv.env.Stderr, clierr.Mask(string(output.EscapeJSON(b)), inv.secrets...))
		return nil
	}
	until := ""
	if s, _ := last["covered_until"].(string); s != "" {
		until = ", up to " + s
	}
	inv.note("%d %s in %d %s%s", said.Items, plural(said.Items, "item", "items"), said.Pages, plural(said.Pages, "page", "pages"), until)
	if end, _ := last["until"].(string); end != "" && until == "" {
		inv.note("read ends before %s", end)
	}
	if from, _ := last["threads_from"].(string); from != "" {
		inv.note("threads looked at from %s", from)
	}

	if !complete {
		inv.note("not complete: %s", strings.Join(said.Incomplete, ", "))
	}
	for _, k := range slices.Sorted(maps.Keys(lists)) {
		if k == "not_covered" {
			continue
		}
		b, err := json.Marshal(lists[k])
		if err != nil {
			return err
		}
		inv.note("%s: %s", output.Clean(k), output.EscapeJSON(b))
	}
	if gaps := gapWords(lists["not_covered"]); len(gaps) > 0 {
		inv.note("not covered: %s", strings.Join(gaps, ", "))
	}
	if r.saved {
		inv.note("what comes later: %s", clierr.ShellQuote(r.next))
	}
	return nil
}

// gapWords are the words of a long read's not_covered, each once (39 When something may be missing).
func gapWords(gaps []any) []string {
	var out []string
	for _, g := range gaps {
		m, _ := g.(map[string]any)
		s, _ := m["what"].(string)
		if t, _ := m["time"].(string); t != "" {
			s += " (" + t + ")"
		}
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
