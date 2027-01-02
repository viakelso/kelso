package pipeline

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// ExecuteApproved runs an approved call (08 State machine: approved → executing → executed | failed | unknown).
// Claim moves the approval to executing exactly once and re-decides it (08 rule 3: the requester's lineage, the
// policy as it is now, the approval counted); a second concurrent call gets approval_closed and runs nothing. The
// stored input then runs through steps 7 to 12 with grants counted against the consumed statement (UseGrant, in
// the op runtime), and the approval ends with the outcome in the transaction of the call's entry. The result is kept
// in Results for the requester's wait, unless the approval had its end already (it was taken for lost, and is unknown).
func (p *Pipeline) ExecuteApproved(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (CallResponse, error) {
	if p.cfg.ServiceQuestions != nil {
		a, err := p.cfg.Approvals.Get(ctx, wsp, id)
		if err != nil {
			return CallResponse{}, err
		}
		if a.Kind == "service" {
			return p.executeService(ctx, wsp, id)
		}
	}
	ctx, end := core.HoldAnswers(audit.OneLimit(ctx), core.APICopies) // neither the limit nor the answers of the request that decided it
	defer end()                                                       // the result kept then counts in Results
	cl, err := p.cfg.Approvals.Claim(ctx, wsp, id)
	if err != nil {
		return CallResponse{}, err
	}
	a := cl.Approval
	r := &run{p: p, call: a.Call, pr: cl.Descriptor.Principal, input: cl.Input, approval: a.ID, desc: cl.Descriptor,
		summary: a.Summary, decision: cl.Decision, decided: true, again: cl.Again, by: a.Origin.Slots}
	ctx = r.with(ctx)
	// The approval's end can be read before the result is stored, so until then it reads as executing (Results.Recording).
	// The result is stored only by who ended the approval: beside another end it would contradict it.
	var resp CallResponse
	defer p.cfg.Results.recorded(wsp, id)
	ended, after := false, (func(context.Context))(nil)
	var tried core.ApprovalStatus // how the call's transaction ends the approval
	r.joint = &Ending{
		In: func(ctx context.Context, q *store.Queries, _ CallResponse, err error) (ferr error) {
			p.cfg.Results.record(wsp, id)
			res := resultOf(err)
			tried = res.Status
			after, ferr = p.cfg.Approvals.FinishIn(ctx, q, wsp, id, res)
			return ferr
		},
		Done: func() { ended = true },
	}
	finish := func(res core.ExecutionResult, err error) {
		if !ended && r.left() {
			// Whoever records the call's end ends the approval with it. That may have been this call, without knowing.
			if tell := after; r.start != nil && tell != nil {
				r.start.Told(func(ctx context.Context) {
					if a, err := p.cfg.Approvals.Get(ctx, wsp, id); err == nil && a.Status == tried {
						tell(ctx)
					}
				})
			}
			return
		}
		if !ended { // the call's end couldn't be recorded, or an internal op has none
			p.cfg.Results.record(wsp, id)
			after = nil
			if ferr := p.cfg.Approvals.Finish(ctx, wsp, id, res); ferr == nil {
				after = func(context.Context) {}
			} else if p.cfg.OnAuditError != nil {
				p.cfg.OnAuditError(ferr)
			}
		}
		if after == nil {
			return
		}
		p.cfg.Results.put(wsp, id, r.origin(), resultEntry{resp: resp, err: err, read: r.isRead(), desc: r.desc, way: r.way, shown: r.shown,
			failed: r.hidErrors, size: int64(len(r.input))})
		after(ctx)
	}
	fail := func(code problem.Code, err error) (CallResponse, error) {
		err = r.refuse(ctx, err)
		finish(core.ExecutionResult{Status: core.ApprovalFailed, Code: string(code), Summary: FailureReason(err)}, err)
		return CallResponse{}, err
	}
	if strings.HasPrefix(a.Op, core.InternalOpPrefix) ||
		cl.Descriptor.Op != nil && strings.HasPrefix(cl.Descriptor.Op.ID, core.InternalOpPrefix) {
		r.internal = &a.Origin // a released value is as much the service's as the answer it was withheld from
		return p.executeInternal(ctx, wsp, cl, finish, func(err error) error { return r.refuse(ctx, err) }, &resp)
	}
	// Step 4 again, before anything is sent, a lookup included: what the check refuses can have changed since the call was
	// held, also with an update of the gateway.
	r.enter(StepOutbound)
	if err := p.checkOutbound(ctx, cl.Descriptor, cl.Input); err != nil {
		return fail(kelso.CodeOf(err), err)
	}
	if cl.Descriptor.Tier == core.TierMCP { // 2r (mcp.go)
		rr, err := r.approvedMCP(ctx, cl)
		if err != nil {
			return fail(kelso.CodeOf(err), err)
		}
		resp, err = r.execute(ctx, rr)
		if !serviceHeld(resp) {
			finishRun(finish, err)
		}
		return resp, err
	}
	if isRaw(cl.Descriptor.Tier) { // raw.go
		rr, err := r.approvedRaw(ctx, cl)
		if err != nil {
			return fail(kelso.CodeOf(err), err)
		}
		resp, err = r.execute(ctx, rr)
		if !serviceHeld(resp) {
			finishRun(finish, err)
		}
		return resp, err
	}
	// Steps 2 and 3 again on the stored input: the op must still be visible to the requester and the input still
	// valid against the op version in the approval (08 rule 2).
	r.enter(StepResolve)
	if cl.Descriptor.Op == nil {
		return fail(problem.NotFound, kelso.New(problem.NotFound, "op"))
	}
	def, op, err := p.cfg.Catalog.Resolve(ctx, r.pr, string(cl.Descriptor.Connection.ID), cl.Descriptor.Op.ID, cl.Descriptor.Op.Version)
	if err != nil {
		return fail(kelso.CodeOf(err), err)
	}
	r.def, r.op = def, op
	if def.LongRead {
		r.read = a.ID
	}
	r.enter(StepDescribe)
	now, _, err := p.cfg.Runtime.Describe(ctx, r.pr, def, op, cl.Input)
	if err != nil {
		return fail(kelso.CodeOf(err), err)
	}
	// The canonical targets policy decided on and the approver saw must still be the input's: a target a canonicaliser
	// resolved by a lookup can be re-pointed between the approval and now (an alias renamed), and the write would act
	// on a target nobody approved.
	if !sameTargets(now.Targets, cl.Descriptor.Targets) {
		return fail(problem.Conflict, kelso.New(problem.Conflict, "a target resolves differently than when the call was approved"))
	}
	// A download's file must still be the one the approver saw (25 Approvals): Describe's metadata step ran again
	// above, and a file replaced under the same bound parameters (another type, size or class, or another bind) is not
	// run on the old approval.
	if !sameFile(now.File, cl.Descriptor.File) {
		return fail(problem.FileChanged, kelso.New(problem.FileChanged, "the file differs from the one that was approved"))
	}
	if cl.Decision.Outcome != core.OutcomeAllow {
		// Claim refuses itself when the re-decision doesn't allow; a decision that still asks or denies here never
		// runs.
		return fail(problem.PolicyDenied, core.Denial(cl.Decision))
	}
	// A lock this op waits on, taken since the call was held (a send of the same draft approved meanwhile).
	if err := r.checkLocks(ctx, cl.Descriptor); err != nil {
		return fail(kelso.CodeOf(err), err)
	}
	var dh [32]byte
	copy(dh[:], r.dhFor(def, cl.Input))
	var readUntil time.Time
	if def.LongRead && a.Bind["until"] != "" {
		var err error
		readUntil, err = time.Parse(time.RFC3339, a.Bind["until"])
		if err != nil || readUntil.IsZero() {
			return fail(problem.Internal, kelso.New(problem.Internal, "the approved history end is invalid"))
		}
	}
	r.dh = dh
	resp, err = r.execute(ctx, core.RunRequest{Call: a.Call, Descriptor: cl.Descriptor, Decision: cl.Decision,
		Def: def, Op: op, Input: cl.Input, DH: dh, Approval: a.ID, Read: r.read, ReadUntil: readUntil})
	if !serviceHeld(resp) {
		finishRun(finish, err)
	}
	return resp, err
}

// finishRun finishes an approval with the outcome of its run.
func finishRun(finish func(core.ExecutionResult, error), err error) { finish(resultOf(err), err) }

// resultOf is how an approval ends whose call ended with err.
func resultOf(err error) core.ExecutionResult {
	switch {
	case err == nil:
		return core.ExecutionResult{Status: core.ApprovalExecuted}
	case kelso.CodeOf(err) == problem.UnknownOutcome:
		return core.ExecutionResult{Status: core.ApprovalUnknown, Code: string(problem.UnknownOutcome), Summary: FailureReason(err)}
	default:
		return core.ExecutionResult{Status: core.ApprovalFailed, Code: string(kelso.CodeOf(err)), Summary: FailureReason(err)}
	}
}

// FailureReason is the reason an approved call failed, for the approval's result summary: the broker's refusal code and
// the error's safe detail, which never hold values (kelso.Error). Anyone who may see the approval reads it, so nothing
// else of the error goes in.
func FailureReason(err error) string {
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		return ""
	}
	d := strings.TrimSpace(ke.Detail)
	if ke.Unanswered { // it says why in words
		return d
	}
	if ke.Refusal != "" && !strings.HasPrefix(d, ke.Refusal) {
		if d == "" {
			d = ke.Refusal
		} else {
			d = ke.Refusal + ": " + d
		}
	}
	return d
}

// InternalResult is what an approved internal op returned.
type InternalResult struct {
	Op     string          // "kelso.content.release@1"
	Result json.RawMessage // the op's result, a JSON value
}

// executeInternal runs an approved kelso.* op: no broker, no grant; the op runs in one transaction, or in its own
// (core.OwnTxOp), and its result reaches the requester once, through Results. An op this gateway doesn't know fails the
// approval closed.
func (p *Pipeline) executeInternal(ctx context.Context, wsp core.WorkspaceID, cl core.Claimed,
	finish func(core.ExecutionResult, error), refuse func(error) error, resp *CallResponse) (CallResponse, error) {
	a := cl.Approval
	a.Use = cl.Descriptor.Principal.Use()
	fail := func(err error) (CallResponse, error) {
		err = refuse(err)
		finish(core.ExecutionResult{Status: core.ApprovalFailed, Code: string(kelso.CodeOf(err)), Summary: FailureReason(err)}, err)
		return CallResponse{}, err
	}
	if cl.Decision.Outcome != core.OutcomeAllow {
		return fail(core.Denial(cl.Decision))
	}
	name := a.Op
	if d := cl.Descriptor.Op; d != nil {
		name = opName(*d)
	}
	op, ok := p.cfg.InternalOps[name]
	if !ok {
		return fail(kelso.New(problem.NotFound, "op"))
	}
	out, err := core.ExecuteInternal(ctx, p.cfg.Tx, wsp, op, a)
	if err != nil {
		ke := asKelso(refuse(err))
		// The op ran, and kelso doesn't follow what it did: it may have committed one of its transactions, so nothing may
		// say when to try again (Sent: core.AnswerOf). Set before finish wakes a waiter that reads this error.
		ke.Sent, ke.Reached, ke.RetryAfter = true, kelso.ReachedUnknown, 0
		finish(core.ExecutionResult{Status: core.ApprovalFailed, Code: string(ke.Code), Summary: FailureReason(ke)}, ke)
		return CallResponse{}, ke
	}
	if len(out) == 0 || !json.Valid(out) {
		out = []byte("null")
	}
	*resp = CallResponse{Call: a.Call, Status: StatusOK, Decision: cl.Decision,
		Internal: &InternalResult{Op: name, Result: out}}
	finish(core.ExecutionResult{Status: core.ApprovalExecuted}, nil)
	if p.cfg.Used != nil {
		p.cfg.Used(ctx, cl.Descriptor.Principal)
	}
	return *resp, nil
}

// sameTargets compares canonical targets as sets per field; an absent field equals an empty one.
func sameTargets(a, b map[string][]string) bool {
	norm := func(m map[string][]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			if len(v) == 0 {
				continue
			}
			s := slices.Clone(v)
			slices.Sort(s)
			out[k] = strings.Join(slices.Compact(s), "\x00")
		}
		return out
	}
	return maps.Equal(norm(a), norm(b))
}

func (r *run) dhFor(def core.OpDef, input json.RawMessage) []byte {
	h, err := dhOf(r.pr.Workspace, def, input)
	if err != nil {
		return make([]byte, 32)
	}
	return h
}

// Results keeps the outcome of approved calls for the requester's wait (GET /v1/approvals/{id}/wait) for a short
// time, in memory. It is the only place the gateway holds an op output after the response, and an entry is handed out to
// the requesting principal only (the leaf of the requester chain; the caller checks it). It is bounded in number and in
// size, and several workspaces have fair parts of both: what is dropped for a new result is an older one of the workspace
// that has more than its part, whose requester then learns the outcome only. That can be a workspace's only result just when
// there are more workspaces with results than places.
type Results struct {
	service func(context.Context, core.Principal, core.Approval) (core.ServiceStoredResult, bool, error)
	// taints raises a reader's session when the result reaches another work session than the call's (Look); the
	// pipeline sets it from Config.Taints.
	taints core.TaintTracker
	// may refuses p what a kept call answered, if p would no longer get it (Look), and kept what somebody withdrew; the
	// pipeline sets both.
	may     func(ctx context.Context, p core.Principal, made bool, e resultEntry) error
	kept    func(ctx context.Context, wsp core.WorkspaceID, o core.Origin) error
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	clock   core.Clock
	entries map[resultKey]*resultEntry
	// recording holds the approvals whose end is being recorded, until their result is stored or known not to come.
	recording map[resultKey]struct{}
	size      int64 // of all entries, in bytes, and of all being read
	held      core.Parts
	reading   core.Parts
}

type resultKey struct {
	wsp core.WorkspaceID
	id  core.ApprovalID
}

type resultEntry struct {
	resp   CallResponse
	err    error
	read   bool // the call was a read (Look)
	desc   core.Descriptor
	origin core.Origin // what the answer came by (put)
	way    string      // how the service was asked (core.RunResult.KeptWay); "" counts as its API
	// shown are the reads that filled the answer beside the call itself (run.answerReads), and failed says that the service
	// reported errors in what was left out of it.
	shown  []core.OpRef
	failed bool
	at     time.Time
	size   int64
	// refused: not the result, but why it can't be read now.
	refused bool
}

// ResultBytes is the memory for the results kept, in bytes, and again that for the copies made while they are read.
const ResultBytes = 64 << 20

// DefaultResultTTL is how long a result waits for its requester.
const DefaultResultTTL = 10 * time.Minute

// NewResults returns a result store keeping at most max entries for ttl each.
func NewResults(clock core.Clock, ttl time.Duration, maxEntries int) *Results {
	if clock == nil {
		clock = core.SystemClock{}
	}
	if ttl <= 0 {
		ttl = DefaultResultTTL
	}
	if maxEntries <= 0 {
		maxEntries = 1000
	}
	return &Results{ttl: ttl, max: maxEntries, clock: clock, entries: map[resultKey]*resultEntry{},
		recording: map[resultKey]struct{}{}, size: ResultBytes}
}

// record says that the end of approval id is about to be recorded, until put stores its result or recorded says that none
// comes.
func (s *Results) record(wsp core.WorkspaceID, id core.ApprovalID) {
	if s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.recording[resultKey{wsp, id}] = struct{}{}
	}
}

func (s *Results) recorded(wsp core.WorkspaceID, id core.ApprovalID) {
	if s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.recording, resultKey{wsp, id})
	}
}

// Recording reports whether this gateway is still recording the end of approval id. Who reads that end meanwhile doesn't
// know yet whether a result comes with it. Ask after reading the approval: once this is false, the result is there or
// won't come.
func (s *Results) Recording(wsp core.WorkspaceID, id core.ApprovalID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.recording[resultKey{wsp, id}]
	return ok
}

// put keeps e, which came by origin, and whose size is that of what it has beside the response.
func (s *Results) put(wsp core.WorkspaceID, id core.ApprovalID, origin core.Origin, e resultEntry) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, key := s.clock.Now(), resultKey{wsp, id}
	for k, e := range s.entries {
		if k == key || now.Sub(e.at) > s.ttl {
			s.drop(k)
		}
	}
	if len(s.entries) >= s.max {
		count := map[core.WorkspaceID]int{}
		most := wsp
		for k := range s.entries {
			if count[k.wsp]++; count[k.wsp] > count[most] {
				most = k.wsp
			}
		}
		s.dropOldest(most)
	}
	e.at, e.origin = now, origin
	e.size += resultSize(e.resp)
	for !s.held.Take(wsp, e.size, s.size) && s.dropOldest(wsp) { // one that holds nothing has room
	}
	s.entries[key] = &e
	delete(s.recording, key) // in one step, so that nobody hears of the end and not of its result
}

// dropOldest drops the oldest result of wsp, with s.mu held, and reports whether there was one.
func (s *Results) dropOldest(wsp core.WorkspaceID) bool {
	var oldest resultKey
	var at time.Time
	for k, e := range s.entries {
		if k.wsp == wsp && (at.IsZero() || e.at.Before(at)) {
			oldest, at = k, e.at
		}
	}
	if at.IsZero() {
		return false
	}
	s.drop(oldest)
	return true
}

// drop forgets the result k, with s.mu held.
func (s *Results) drop(k resultKey) {
	e := s.entries[k]
	delete(s.entries, k)
	s.held.Give(k.wsp, e.size)
}

// errReading refuses a result while its workspace is being sent as many as it has memory for. The call ran, so it says
// what to repeat.
func errReading() error {
	return &kelso.Error{Code: problem.RateLimited, Sent: true, Reached: kelso.ReachedUnknown,
		Detail: "the call ran, but the gateway is sending as many results as it has memory for; wait for the approval again, don't repeat the call"}
}

// read returns the result k for ctx's request, and forgets it when once is set. Its copies count until the request is
// answered: many slow readers of one large result must not take all memory.
func (s *Results) read(ctx context.Context, k resultKey, once bool) (resultEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[k]
	if e == nil {
		return resultEntry{}, false
	}
	if s.clock.Now().Sub(e.at) > s.ttl {
		s.drop(k)
		return resultEntry{}, false
	}
	n := core.AnswerCopies(ctx) * e.size
	if !s.reading.Take(k.wsp, n, s.size) {
		return resultEntry{err: errReading(), refused: true}, true
	}
	core.UntilAnswered(ctx, func() { s.reading.Give(k.wsp, n) })
	if once {
		s.drop(k)
	}
	return *e, true
}

// resultSize is about what a result takes in memory: its content, and something for what comes with it.
func resultSize(r CallResponse) int64 {
	n := 1<<10 + len(r.Output)
	if r.Internal != nil {
		n += len(r.Internal.Result)
	}
	if sc := r.Screening; sc != nil {
		n += 256 * (len(sc.Fields) + len(sc.Unscreened) + len(sc.Items))
	}
	return int64(n)
}

// Take returns and removes the result of an approved call. ok is false when there is none (not executed yet,
// expired, or already taken).
func (s *Results) Take(wsp core.WorkspaceID, id core.ApprovalID) (CallResponse, error, bool) {
	return s.take(context.Background(), wsp, id)
}

func (s *Results) take(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (CallResponse, error, bool) {
	e, ok := s.read(ctx, resultKey{wsp, id}, true)
	return e.resp, e.err, ok
}

// sameFile reports whether a fresh download descriptor's file part is the approved one: delivery, declared type,
// class, size and the file route's bound parameters. Two nil parts (not a download) are the same.
func sameFile(now, approved *core.FileDescriptor) bool {
	if now == nil || approved == nil {
		return now == nil && approved == nil
	}
	sameSize := now.Size == nil && approved.Size == nil || now.Size != nil && approved.Size != nil && *now.Size == *approved.Size
	return sameSize && now.Deliver == approved.Deliver && now.Type == approved.Type && now.Class == approved.Class &&
		maps.Equal(now.Bind, approved.Bind) && sameStages(now.Staged(), approved.Staged())
}

// sameStages compares an upload's staged files one by one, in order (sameStage).
func sameStages(now, approved []*core.StageFacts) bool {
	if len(now) != len(approved) {
		return false
	}
	for i := range now {
		if !sameStage(now[i], approved[i]) {
			return false
		}
	}
	return true
}

// sameStage compares an upload's staged file: the same stage with the same hash and size. The stage can't change while
// it is bound, and its reader re-hashes it as the broker sends it; this refuses a stage replaced under the same call.
func sameStage(now, approved *core.StageFacts) bool {
	if now == nil || approved == nil {
		return now == nil && approved == nil
	}
	return now.ID == approved.ID && now.SHA256 == approved.SHA256 && now.Size == approved.Size
}

// Look returns the result of approved call a for p, when p may have it, and uses nothing up. The principal that made the
// call, and the call's chain root itself or one of the root's own devices (the user it acts for: `kelso approvals wait` from
// their profile; never an app acting for the user), read it as often as they ask while it is kept; nobody else does (another
// agent of the same user, an app, a decider's web session, another user). A reader in another work session than the call's
// has that session's taint raised to the result's first, as any content read does; if that fails, the result is not handed
// out: a read's reader gets internal, a write's unknown_outcome, since the write ran. An internal op's value (a released
// value) is only for the session the release raised, and once: before it is handed out it must be used up (Use).
//
// What the call answered is handed out only while the reader may have it (05 The live check). Else a read's reader is
// refused, and a write's hears how it ended, without what the service answered.
func (s *Results) Look(ctx context.Context, wsp core.WorkspaceID, p core.Principal, a core.Approval) (Result, bool) {
	if s == nil {
		return Result{}, false
	}
	internal := strings.HasPrefix(a.Op, core.InternalOpPrefix)
	if internal && (!a.MadeBy(p) || a.Session != p.Session) || !a.MadeBy(p) && !rootOwn(p, a.Requester.Root()) {
		return Result{}, false
	}
	var e resultEntry
	var ok bool
	if a.ServiceCall {
		e, ok = s.readService(ctx, wsp, p, a)
	} else {
		e, ok = s.read(ctx, resultKey{wsp, a.ID}, false)
	}
	if !ok {
		return Result{}, false
	}
	if internal && !e.refused && e.err == nil && s.kept != nil {
		if err := s.kept(ctx, wsp, e.origin); err != nil {
			return Result{Err: keptBack(err)}, true // and it stays, for when they agree again
		}
	}
	if !internal && !e.refused && e.err == nil && s.may != nil {
		if err := s.may(ctx, p, a.MadeBy(p), e); err != nil {
			if e.read || !refusal(err) {
				return Result{Err: keptBack(err)}, true
			}
			return Result{Response: e.withoutContent(err)}, true
		}
	}
	if !internal && s.taints != nil && p.Session != a.Session && e.resp.Screening != nil {
		sc := *e.resp.Screening // Observe records on the screening it is given; the kept result stays as it was
		if _, err := s.taints.Observe(ctx, p, p.Session, &sc); err != nil {
			ke := &kelso.Error{Code: problem.Internal, Detail: "taint", Err: err, Reached: kelso.ReachedUnknown}
			if !e.read {
				ke.Code, ke.Detail = problem.UnknownOutcome, "the call ran, but this session can't take its result; check at the service before trying again"
			}
			return Result{Err: ke}, true
		}
	}
	return Result{Response: e.resp, Err: e.err, Once: internal && !e.refused}, true
}

// refusal reports whether err says that something isn't allowed, and not that it couldn't be found out.
func refusal(err error) bool {
	switch kelso.CodeOf(err) {
	case problem.Transient, problem.RateLimited, problem.CheckUnavailable, problem.Internal:
		return false
	}
	return true
}

// saysWhy reports whether err's own text says why content isn't handed out, and who can change it. Otherwise a rule of kelso's does.
func saysWhy(err *kelso.Error) bool {
	return err.Code == problem.ProviderRule || err.Code == problem.UseNotPermitted
}

// keptBack is err as the answer of a call that ran: it must not read as if the call hadn't.
func keptBack(err error) error {
	ke := &kelso.Error{Code: problem.Internal, Err: err}
	if was := (*kelso.Error)(nil); errors.As(err, &was) {
		c := *was
		ke = &c
	}
	ke.Sent, ke.Reached = true, kelso.ReachedUnknown
	says := ke.Detail
	ke.Detail = "the call ran, but its result can't be handed out now; wait for the approval again, don't repeat the call"
	if refusal(err) {
		ke.Detail = "the call ran, but its result may no longer be read"
		if saysWhy(ke) {
			ke.Detail += ": " + says
		}
	}
	return ke
}

// mayHave refuses by the content of the kept call e if they would no longer get it: they must still see the connection, the
// access that reads must cover the call now, and the policy must still allow it on that connection as it is now, with the
// approval it had. A person who reads on their own device what their agent's call brought (made is false) reads their own
// content: the agent's access isn't asked, which may be over. The reads that filled its answer must be allowed outright, as when it ran: nobody approved them. What the
// session has read since doesn't count: that includes this very result.
func (p *Pipeline) mayHave(ctx context.Context, by core.Principal, made bool, e resultEntry) error {
	d := e.desc
	conn, err := p.cfg.Catalog.Connection(ctx, by, string(d.Connection.ID))
	if err != nil {
		return err
	}
	d.Connection, d.Now = conn, p.cfg.Clock.Now()
	now := by
	if p.cfg.Stands != nil {
		asked := d
		asked.Principal = by
		if now, err = p.cfg.Stands(ctx, asked); err != nil {
			return err
		}
	}
	if made {
		d.Principal = now
	} else { // still the agent's call to the policy's rules, within the limits of who reads
		d.Principal.Roles, d.Principal.Constraints = now.Roles, now.Constraints
	}
	if dec := p.cfg.Policy.Decide(ctx, d, core.DecisionContext{Approved: true, Latest: true, KeepTaint: true}); dec.Outcome != core.OutcomeAllow {
		return core.Denial(dec)
	}
	for _, read := range e.shown {
		if dec := p.cfg.Policy.Decide(ctx, asRead(d, read), core.DecisionContext{Latest: true, KeepTaint: true}); dec.Outcome != core.OutcomeAllow {
			return core.Denial(dec)
		}
	}
	// The consent first: without it nothing that the rule asks for helps.
	if err := p.cfg.Consents.Kept(ctx, by.Workspace, e.origin); err != nil {
		return err
	}
	if p.cfg.MCPServers == nil {
		return nil
	}
	// What the service's provider says about who gets what came this way, for who reads it and as it is now.
	m, _, err := p.cfg.MCPServers.MCPManifest(ctx, by.Workspace, conn.ID)
	if err != nil {
		return err
	}
	if rule := m.Forbids(string(now.Use()), cmp.Or(e.way, manifest.WayAPI), d.Now); rule != nil {
		return &kelso.Error{Code: problem.ProviderRule, Detail: core.SaysTo(rule, now)}
	}
	return nil
}

// Use uses up the result of approval id, and reports whether it was still there: of two who looked at it, one may hand it out.
func (s *Results) Use(wsp core.WorkspaceID, id core.ApprovalID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := resultKey{wsp, id}
	if s.entries[k] == nil {
		return false
	}
	s.drop(k)
	return true
}

// rootOwn reports whether p is root itself, with a token, or one of root's own devices: not a web session, not an
// app acting for the user, and not an agent or anything else further down a chain.
func rootOwn(p core.Principal, root core.PrincipalID) bool {
	if p.WebSession != "" || p.App != "" || root == "" || p.Root() != root {
		return false
	}
	switch n := len(p.Chain.IDs); p.Kind {
	case ids.KindUser:
		return n == 1
	case ids.KindDevice:
		return n == 2
	}
	return false
}
