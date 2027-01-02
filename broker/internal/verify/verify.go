// Package verify is the broker's verification order and execution (06 Verification order at the broker): for each
// ExecRequest it runs the checks in a fixed order, stops at the first failure and answers REFUSED with that check's
// code, hands an action that passed every check to its executor, checks the response, signs a receipt and appends
// it to the receipt log.
//
//  1. COSE structure, algorithm, kid in the pinned keyset (one keyset refresh on an unknown kid), signature:
//     grant_invalid, unknown_kid
//  2. audience and workspace: wrong_audience
//  3. time window, lifetime, issued after boot: grant_expired
//  4. grant id not seen before: grant_replayed
//  5. connection known, store available: connection_unknown, store_unavailable
//  6. ceiling: access, ops, tiers, root principal (ceiling_denied); rate and concurrency (rate_limited); the rate
//     group of the request's route (rate_limited, charged once steps 7–9 passed: ceiling.Groups)
//  7. the action matches the grant: rh / ah and tdh recomputed, credential actions allowed over the tunnel and
//     naming a matching change, OAuth state hash: request_mismatch, change_required, state_mismatch, local_only
//  8. manifest: method and path match a route of the op (or the raw classifier), class not weaker than cls, read
//     connections run read routes only: route_mismatch
//  9. approval evidence present: evidence_unsupported (v1 brokers verify no evidence, ADR-0022)
//  10. and 11. outbound (Outbound): fence_violation, ssrf_blocked, upstream_error
//  12. response: size cap, compressed bodies refused unless the connector allows decompression, leak scan, account
//     id against the pin where the route declares one: response_too_large, account_mismatch
//  13. receipt signed and appended to the receipt log
//
// A request that fails any of steps 1–9 never reaches the Outbound or the credential prober (no network call); a
// property test holds this.
//
// Receipts for refusals. A grant that passed steps 1 and 2 is the gateway's, so its refusal is evidence and is
// logged, but not always as a receipt of its own: an expired or replayed grant (steps 3 and 4) executed nothing
// and anyone holding an old grant can resend it without limit, so those refusals are counted into the receipt
// log's tally (receipts.Log.Refused) instead. Refusals at steps 5 and 6, before the rate limiter, get receipts
// within a broker-wide budget (RefusalReceiptRate, RefusalReceiptBurst) and are tallied beyond it. Refusals at
// steps 7–9 passed the rate limiter and always get a receipt.
package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/stagingwire"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// Limits (06 Transport, 06 Failure behaviour and versioning).
const (
	DefaultTimeout    = 30 * time.Second
	MaxHeaders        = 100
	receiptOutOK      = "ok"
	receiptOutRefused = "refused"
	receiptOutFailed  = "failed"
	receiptOutUnknown = "unknown"
)

// Config configures an Executor. Every field except MCP, Streams and Groups is required.
type Config struct {
	BrokerID  string
	Workspace string
	Boot      time.Time // process start; grants issued earlier are refused (step 3)
	Now       func() time.Time
	// Uptime is how long the process has run. Optional: Now less Boot, which the monotonic clock measures when both are from
	// time.Now. Boot alone is wrong for good if the host's clock was wrong at the start.
	Uptime  func() time.Duration
	Keys    Keys
	State   *state.State
	Limiter *ceiling.Limiter
	// Groups, when set, is the rate group budget calls share with polls (ceiling.Groups): every request of a typed
	// op, and a raw request that matches an op's route, takes one request of its route's rate group
	// (manifest.CallRateGroup); a raw request that matches none takes one of the raw tier's group
	// (manifest.RawRateGroup) and raw GraphQL one of the GraphQL tier's (manifest.GraphQLRateGroup). It is charged
	// once steps 7–9 passed, or refused at step 6 with rate_limited and the wait (ExecResult.retry_after_ms).
	Groups *ceiling.Groups
	// ShareKey, when set, is told of each connection before its request takes from a rate group, so that it draws on the
	// budget it shares with others (watch.PollScheduler.ShareKey).
	ShareKey    func(ctx context.Context, con string)
	Outbound    Outbound
	Scanner     Scanner
	Credentials Credentials // usually the State, wrapped by the OAuth package
	Receipts    *receipts.Log
	MCP         MCP
	Streams     Streams
	// Mail runs mail verbs (ADR-0060); nil fails every mail action.
	Mail Mail
	// Log receives a line for every rate_limited refusal; nil discards.
	Log *slog.Logger
}

// Executor runs ExecRequests. It is safe for concurrent use.
type Executor struct {
	c      Config
	replay *replayCache
	gates  *gates
	// ahead is how many seconds the gateway's clock runs ahead of the broker's (from Welcome; 0 when behind), at
	// most grant.ClockSkewSeconds. Step 3 refuses grants issued before boot + ahead: a grant accepted just before a
	// restart, with an iat up to the skew in the future, would otherwise pass again after it, the replay cache being
	// in memory (06 Verification order, step 4). This covers an honest gateway's clock; a grant whose iat runs ahead
	// of the clock the gateway reports can still replay, but only the gateway can sign one.
	ahead atomic.Int64
	// maxResponse is the largest response body a call returns: the gateway's Welcome.max_response_body
	// (SetMaxResponse), tunnelwire.DefaultMaxResponse until a Welcome sets it.
	maxResponse       atomic.Uint64
	serviceQuestions  atomic.Bool
	questionRetention atomic.Int64
	live              liveSessions
	questionEnds      chan *brokerv1.ServiceQuestionEnd
	// maxRequest and maxHeaders are the largest request body and headers of an execution: the gateway's Welcome
	// (SetRequestLimits), tunnelwire's defaults until one sets them.
	maxRequest, maxHeaders atomic.Uint64
	// held ends the requests held for their rate tokens, by exec id (CancelHeld).
	heldMu sync.Mutex
	held   map[string]map[*int]context.CancelFunc
}

// SetMaxResponse records the response size the gateway announced in Welcome (max_response_body; 0: a gateway before
// it, tunnelwire.LegacyMaxResponse). Calls read no more than it from a service, MCP answers included.
func (e *Executor) SetMaxResponse(n uint64) { e.maxResponse.Store(tunnelwire.Announced(n)) }

// MaxResponse returns the largest response body a call returns now (SetMaxResponse).
func (e *Executor) MaxResponse() int64 { return int64(e.maxResponse.Load()) } //nolint:gosec // G115: at most 1 GiB

// SetRequestLimits records the request sizes the gateway announced in Welcome (max_request_body, max_request_headers).
func (e *Executor) SetRequestLimits(body, headers uint64) {
	body, headers = tunnelwire.RequestLimits(body, headers)
	e.maxRequest.Store(body)
	e.maxHeaders.Store(headers)
}

// SetGatewayClockAhead records how far the gateway's clock runs ahead of the broker's, as a Welcome showed it. The
// largest value seen since boot counts.
func (e *Executor) SetGatewayClockAhead(d time.Duration) {
	sec := min(max(int64(d/time.Second), 0), grant.ClockSkewSeconds)
	for {
		cur := e.ahead.Load()
		if sec <= cur || e.ahead.CompareAndSwap(cur, sec) {
			return
		}
	}
}

// New returns an Executor.
func New(c Config) (*Executor, error) {
	if c.BrokerID == "" || c.Workspace == "" || c.Boot.IsZero() || c.Keys == nil || c.State == nil || c.Limiter == nil ||
		c.Outbound == nil || c.Scanner == nil || c.Credentials == nil || c.Receipts == nil {
		return nil, errors.New("verify: incomplete configuration")
	}
	if c.Receipts.BrokerID() != c.BrokerID {
		return nil, errors.New("verify: receipt signer is not this broker")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Uptime == nil {
		c.Uptime = func() time.Duration { return c.Now().Sub(c.Boot) }
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	e := &Executor{c: c, replay: newReplayCache(), gates: newGates(), questionEnds: make(chan *brokerv1.ServiceQuestionEnd, mcpLiveSessions)}
	e.maxResponse.Store(tunnelwire.DefaultMaxResponse)
	e.SetRequestLimits(tunnelwire.DefaultMaxRequest, tunnelwire.DefaultMaxHeaders)
	return e, nil
}

// Delivery is what became of a result on its way to the gateway.
type Delivery uint8

const (
	NotSent     Delivery = iota // the gateway gave it up, or got another one in its place
	Sent                        // its last frame was sent
	SentUnknown                 // the session ended first: the gateway may have all of it or nothing
)

// Result is the answer to one ExecRequest: the ExecResult frame and the response body to stream in ExecBody frames.
type Result struct {
	Frame *brokerv1.ExecResult
	Body  []byte
	// Sent is set for a question on a live session: who sends Frame calls it once, with what became of it.
	Sent func(Delivery)
	// Stream is set for a file step whose Frame has stream set: the body follows from it, and it must be finished
	// (files.go).
	Stream StreamBody
}

// checked is what steps 1–9 established.
type checked struct {
	g     grant.Grant
	rec   brokerlocal.ConnectionRecord
	m     *state.Manifest
	route *manifest.RouteMatch
	find  *manifest.Wanted // the item that a request on a route with find is for
	tool  *opTool          // the op a remote MCP action carries out (mcp.go)
	group string           // the rate group the request draws from (manifest.CallRateGroup); "" for none
	cost  int              // how much it takes from the group (manifest.CallRateCost); 0 counts as 1
	// background: the grant's op is background work (manifest.Op.Background), so it takes only what the connection's limit
	// and its rate group can spare. Step 8 holds the request to that op's routes.
	background   bool
	stagingRetry bool
	write        bool
	slot         string
	signIn       string // a remote MCP action's sign-in slot, used first while it holds a credential (mcp.go)
	header       http.Header
	release      func()
	file         *fileStep  // a file step's host and streaming slot (files.go)
	mail         *mailState // a mail action's verb and parsed arguments (mail.go)
}

// refusal is a failed check: the step and the code.
type refusal struct {
	step   int
	code   string
	wait   time.Duration // rate_limited: until the request would fit (ceiling.RetryAfter)
	reason string        // rate_limited: the limit that refused ("rate", "concurrency", "rate group", …)
	hold   time.Duration // rate_limited: how long the request could have been held (holdBudget); 0: not at all
	detail string        // what the caller is told beside the code (ceiling.NoRoomError)
}

func refused(step int, err error) *refusal {
	r := &refusal{step: step, code: grant.RefusalCode(err), wait: ceiling.RetryAfter(err), reason: ceiling.Reason(err)}
	if r.code == grant.RefusalRateLimited && r.wait <= 0 {
		r.wait = ceiling.BusyRetry // every rate_limited refusal carries a wait
	}
	if none, ok := errors.AsType[*ceiling.NoRoomError](err); ok {
		r.detail = none.Error()
	}
	return r
}

func refusedCode(step int, code string) *refusal { return &refusal{step: step, code: code} }

// Exec verifies and runs one ExecRequest with its complete request body (the tunnel assembles ExecBody frames,
// at most the gateway's max_request_body). It never panics on untrusted input and never returns a secret.
func (e *Executor) Exec(ctx context.Context, req *brokerv1.ExecRequest, body []byte) Result {
	t0 := e.c.Now()
	if req == nil {
		req = &brokerv1.ExecRequest{}
	}
	ck, ref := e.check(ctx, req, body)
	defer func() { // a file step's stream takes ck.release over (files.go)
		if ck != nil && ck.release != nil {
			ck.release()
		}
	}()
	if ref != nil {
		res := Result{Frame: &brokerv1.ExecResult{ExecId: req.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: ref.code, RefusalDetail: grant.RefusalDetail(ref.code, ref.detail), RetryAfterMs: retryAfterMs(ref.wait)}}
		e.logRateLimited(ck, ref)
		if ck != nil { // the grant verified and is ours (steps 1 and 2 passed): its refusal is logged
			e.logRefusal(ctx, res.Frame, ck, ref, t0)
		}
		return res
	}
	if grant.IsUpload(ck.g) { // upload.go: an upload step's body streams through ExecUpload, never assembled
		frame := &brokerv1.ExecResult{ExecId: req.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: grant.RefusalRequestMismatch}
		e.logRefusal(ctx, frame, ck, refusedCode(7, grant.RefusalRequestMismatch), t0)
		return Result{Frame: frame}
	}
	if ck.g.Act.K == grant.ActionMail && ck.g.Act.Xfer != "" {
		return e.executeMailPart(ctx, req, ck, t0) // 32 Attachments (mail_files.go)
	}
	if ck.g.Act.Xfer != "" {
		return e.executeFile(ctx, req, ck, t0) // files.go
	}
	return e.execute(ctx, req, body, ck, t0)
}

// logRateLimited leaves the broker log line of a rate_limited refusal (06 Verification order): the connection, the
// limit that refused, the wait until it would fit and, for a request the gateway let the broker hold, how long it
// could be held (hold): a refusal whose retry_after exceeds its hold is one whose wait didn't fit before its
// deadline, and reason "broker stopping" one the broker ended while it held it.
func (e *Executor) logRateLimited(ck *checked, ref *refusal) {
	if ref.code != grant.RefusalRateLimited {
		return
	}
	con := ""
	if ck != nil {
		con = ck.g.Con
	}
	e.c.Log.Warn("request refused: rate_limited", "connection", con, "reason", ref.reason, "step", ref.step,
		"retry_after", ref.wait, "hold", ref.hold)
}

// logRefusal records a refusal of a verified grant: tallied for steps 3 and 4 and over the budget for 5 and 6,
// a receipt otherwise (see the package comment).
func (e *Executor) logRefusal(ctx context.Context, frame *brokerv1.ExecResult, ck *checked, ref *refusal, t0 time.Time) {
	switch {
	case ref.step <= 4,
		ref.step <= 6 && !e.gates.refusalReceipt(e.c.Now()):
		_ = e.c.Receipts.Refused(context.WithoutCancel(ctx), ref.code, ck.g.Gid)
	default:
		e.sign(ctx, frame, ck, t0, 0, nil, 0, "")
	}
}

// check runs steps 1–9. It returns the checked grant once steps 1 and 2 passed (even when a later step refused),
// and the first refusal.
func (e *Executor) check(ctx context.Context, req *brokerv1.ExecRequest, body []byte) (*checked, *refusal) {
	// Step 1.
	if len(req.GetGrant()) > grant.MaxGrantBytes {
		return nil, refusedCode(1, grant.RefusalGrantInvalid)
	}
	g, err := grant.Verify(req.GetGrant(), e.c.Keys.Keyset())
	if grant.RefusalCode(err) == grant.RefusalUnknownKid {
		if msg, perr := cose.Parse(req.GetGrant(), grant.ContentType); perr == nil &&
			e.gates.refresh(msg.Header.Kid, e.c.Now()) && e.c.Keys.Refresh(ctx, msg.Header.Kid) {
			g, err = grant.Verify(req.GetGrant(), e.c.Keys.Keyset())
		}
	}
	if err == nil {
		err = grant.CheckFilePeer(g, fileProtocol) // files.go: no xfer grant before the broker streams
	}
	if err != nil {
		return nil, refused(1, err)
	}
	// Steps 2 and 3.
	now := e.c.Now()
	boot := now.Add(time.Duration(e.ahead.Load())*time.Second - e.c.Uptime())
	if err := grant.CheckClaims(g, grant.Expect{Audience: e.c.BrokerID, Workspace: e.c.Workspace, Now: now, Boot: boot}); err != nil {
		if grant.RefusalCode(err) == grant.RefusalWrongAudience {
			return nil, refused(2, err)
		}
		return &checked{g: g}, refused(3, err)
	}
	ck := &checked{g: g}
	// Step 4.
	keep := time.Unix(int64(min(g.Exp, uint64(1)<<62)), 0).Add(grant.ClockSkewSeconds * time.Second)
	if err := e.replay.claim(g.Gid, keep, now); err != nil {
		return ck, refused(4, err)
	}
	// Step 5. A receipt log that can't be written counts as an unavailable store: nothing runs without its
	// receipt (06 invariant 7).
	if !e.c.State.Store().Available() || !e.c.Receipts.Healthy() {
		return ck, refusedCode(5, grant.RefusalStoreUnavailable)
	}
	// A pool carries out a destruction also for a connection or slot it doesn't know, after a restore or a deletion on its
	// host: the number must be retired all the same, and the gateway would wait for the confirmation for ever.
	destroying := g.Act.K == grant.ActionCredential && g.Act.Op == ceiling.OpDestroy && e.c.State.Store().TakesOrders()
	staging, supportsStaging := e.c.Credentials.(StagingCredentials)
	supportsStaging = supportsStaging && staging.StagingSupported()
	dropping := g.Act.K == grant.ActionCredential && g.Act.Op == grant.OpStagingDrop && supportsStaging
	ck.stagingRetry = g.Act.K == grant.ActionCredential && grant.IsStaging(g.Act.Op) && supportsStaging && staging.StagingTerminal(g, req.GetCredential())
	retiring := destroying || dropping || ck.stagingRetry
	record := e.c.State.Record
	if retiring {
		record = e.c.State.StoredRecord // it doesn't wait for the account's limits to be readable either
	}
	rec, ok, err := record(g.Con)
	if err != nil {
		return ck, refusedCode(5, grant.RefusalStoreUnavailable)
	}
	if !ok {
		if !retiring {
			return ck, refusedCode(5, grant.RefusalConnectionUnknown)
		}
		rec = brokerlocal.ConnectionRecord{ID: g.Con}
	}
	ck.rec = rec
	ck.m, _ = e.c.State.Manifests().Get(rec.Connector, rec.Major)
	// Step 6. A locally begun OAuth flow is judged by the state the broker holds, not by anything the grant says.
	localFlow := false
	if c := req.GetCredential(); c != nil && g.Act.K == grant.ActionCredential && g.Act.Op == ceiling.OpOAuthComplete {
		if lf, ok := e.c.Credentials.(LocalFlows); ok {
			localFlow = lf.LocalFlow(g.Con, c.GetSlot(), c.GetOauthState())
		}
	}
	if !retiring {
		if err := ceiling.Check(rec, g, localFlow); err != nil {
			if wide, ok, werr := e.c.State.RecordForAnySignIn(rec.ID); werr == nil && ok && ceiling.Check(wide, g, localFlow) == nil {
				return ck, &refusal{step: 6, code: grant.RefusalUseNotPermitted, detail: string(appuse.SignedInToRead)}
			}
			return ck, refused(6, err)
		}
	}
	// 27: a locked connection, or a local broker's, takes no credential change over the tunnel; a flow begun on
	// the host still completes.
	if c := req.GetCredential(); c != nil && g.Act.K == grant.ActionCredential && !localFlow && !retiring {
		switch c.GetOp() {
		case state.OpPut, state.OpRotate, state.OpOAuthBegin, state.OpOAuthComplete, grant.OpStagingBegin, grant.OpStagingStage, grant.OpStagingActivate:
			if err := e.c.State.RemoteCredentialAllowed(rec.ID, c.GetSlot()); err != nil {
				// 27: a full lock, or a first credential in local mode. The grant refusal stays local_only (its
				// codes are fixed); the reason says which.
				return ck, refused(6, &grant.Error{Code: grant.RefusalLocalOnly, Reason: state.ReasonOf(err)})
			}
		}
	}
	if r := e.checkFiles(ctx, ck); r != nil { // files.go: files ceiling and a streaming slot
		return ck, r
	}
	hold := e.holdBudget(req, g)
	bucket, rate := rec.ID, rec.Ceiling.Rate
	if retiring {
		bucket, rate = ceiling.DestroyBucket(string(e.c.State.Store().KeySpace())), ceiling.DestroyRate
	}
	ck.background = !retiring && ck.m != nil && ck.m.Manifest.IsBackground(g.Act.Op)
	var release, refund func()
	var lh ceiling.Hold
	if ck.background {
		hold = 0 // never held: that takes a token ahead of its time
		release, refund, err = e.c.Limiter.AcquireBackground(bucket, rate)
	} else {
		release, lh, err = e.c.Limiter.AcquireWithin(bucket, rate, g.Call, hold)
	}
	if err != nil {
		return ck, e.noRoom(ck, err, hold)
	}
	ck.release = ck.withFileRelease(release)
	// Step 7.
	if r := e.matchAction(req, body, ck); r != nil {
		lh.Cancel() // a token taken ahead of time for a request that won't run goes back
		return ck, r
	}
	// Step 8.
	if r := e.matchRoute(req, body, ck); r != nil {
		lh.Cancel()
		return ck, r
	}
	// Step 9.
	if len(g.Appr) > 0 {
		lh.Cancel()
		return ck, refusedCode(9, grant.RefusalEvidenceUnsupported)
	}
	// Step 6, the rate group: charged last, so a request refused at steps 7–9 costs its group nothing. Its refusal
	// is a rate refusal of step 6 (refusal receipts within the budget).
	var gh ceiling.Hold
	if e.c.Groups != nil && ck.group != "" {
		if e.c.ShareKey != nil {
			e.c.ShareKey(ctx, rec.ID)
		}
		e.c.Groups.Provider(rec.ID, &ck.m.Manifest)
		if rm := ck.m.Manifest.ForConnection(rec.Ceiling.Rate); ck.background {
			if err = e.c.Groups.Background(rec.ID, rm, ck.group, ck.cost, e.c.Now()); err != nil {
				refund()
			}
		} else {
			gh, err = e.c.Groups.CallWithin(rec.ID, rm, ck.group, ck.cost, g.Call, e.c.Now(), hold)
		}
		if err != nil {
			lh.Cancel()
			return ck, e.noRoom(ck, err, hold)
		}
	}
	if ck.background {
		e.c.Limiter.BackgroundPassed(rec.ID)
	}
	if r := e.wait(ctx, req.GetExecId(), ck, lh, gh, hold); r != nil {
		return ck, r
	}
	return ck, nil
}

// MaxHold is the longest the broker holds a request for its rate tokens, whatever ExecRequest.hold_ms asks.
const MaxHold = 60 * time.Second

// ReasonStopping is the reason of a held request's refusal when the broker stops (or the request's context ends)
// before its tokens are due: it never ran.
const ReasonStopping = "broker stopping"

// ReasonCanceled is the reason of a held request's refusal when the gateway cancels it (CancelHeld) before its
// tokens are due: it never ran.
const ReasonCanceled = "canceled"

// CancelHeld ends the requests with exec id that are held for their rate tokens: each is refused rate_limited with
// reason ReasonCanceled and gives its tokens back. A request that already runs is not affected. The tunnel calls it
// when the gateway cancels an execution (its caller gave up): a held request hasn't reached the service, so it
// needn't run after its answer stopped mattering. It reports whether one was held.
func (e *Executor) CancelHeld(execID string) bool {
	e.heldMu.Lock()
	defer e.heldMu.Unlock()
	for _, cancel := range e.held[execID] {
		cancel()
	}
	return len(e.held[execID]) > 0
}

// holding registers a held request under its exec id for CancelHeld; the returned func unregisters it.
func (e *Executor) holding(execID string, cancel context.CancelFunc) func() {
	key := new(int)
	e.heldMu.Lock()
	defer e.heldMu.Unlock()
	if e.held == nil {
		e.held = map[string]map[*int]context.CancelFunc{}
	}
	if e.held[execID] == nil {
		e.held[execID] = map[*int]context.CancelFunc{}
	}
	e.held[execID][key] = cancel
	return func() {
		e.heldMu.Lock()
		defer e.heldMu.Unlock()
		delete(e.held[execID], key)
		if len(e.held[execID]) == 0 {
			delete(e.held, execID)
		}
	}
}

// holdBudget is how long a request may be held for its rate and rate group tokens (06 Held requests): what the
// gateway asks (hold_ms, at most MaxHold), and only while the request's whole execution timeout (the grant's
// lim.tmo, DefaultTimeout by default) still fits before its deadline and its grant is still valid (exp plus the
// skew step 3 allows) when it runs. 0 when the request may not be held.
func (e *Executor) holdBudget(req *brokerv1.ExecRequest, g grant.Grant) time.Duration {
	hold := min(time.Duration(req.GetHoldMs())*time.Millisecond, MaxHold)
	if hold <= 0 {
		return 0
	}
	if ms := req.GetDeadlineUnixMs(); ms > 0 {
		tmo := DefaultTimeout
		if g.Lim != nil && g.Lim.Tmo != nil {
			tmo = time.Duration(min(*g.Lim.Tmo, grant.MaxTimeoutMillis)) * time.Millisecond
		}
		// The deadline is a wall-clock bound, as in deadline(); the grant's exp is in grant time (Config.Now).
		hold = min(hold, time.Until(time.UnixMilli(ms))-tmo)
	}
	exp := time.Unix(int64(min(g.Exp, uint64(1)<<62)), 0).Add(grant.ClockSkewSeconds * time.Second)
	return max(min(hold, exp.Sub(e.c.Now())), 0)
}

// refusedHeld is refused for a rate_limited refusal of a request that could be held for hold.
func refusedHeld(step int, err error, hold time.Duration) *refusal {
	r := refused(step, err)
	r.hold = hold
	return r
}

// noRoom is the refusal of a request that a rate, the slots or its rate group had no room for. A background read, which
// comes after all other requests, also learns when that has kept every one of them out for long.
func (e *Executor) noRoom(ck *checked, err error, hold time.Duration) *refusal {
	r := refusedHeld(6, err, hold)
	if ck.background && r.code == grant.RefusalRateLimited {
		r.detail = e.c.Limiter.BackgroundRefused(ck.rec.ID, r.wait)
	}
	return r
}

// wait holds a request that passed steps 1–9 until its connection rate and rate group tokens, taken ahead of their
// time (lh, gh), are both due: the later of the two. When ctx ends first (the broker stops) or the gateway cancels
// the request (CancelHeld), both tokens go back and the request is refused rate_limited at step 6 with reason
// ReasonStopping or ReasonCanceled: it never ran. The request keeps its concurrency slot and its place in the
// broker's in-flight cap while it waits.
func (e *Executor) wait(ctx context.Context, execID string, ck *checked, lh, gh ceiling.Hold, hold time.Duration) *refusal {
	w, reason := lh.Wait, lh.Reason
	if gh.Wait > w {
		w, reason = gh.Wait, gh.Reason
	}
	if w <= 0 {
		return nil
	}
	hctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer e.holding(execID, cancel)()
	t := time.NewTimer(w)
	defer t.Stop()
	select {
	case <-t.C:
		e.c.Log.Info("request held for its rate", "connection", ck.g.Con, "reason", reason, "waited", w, "hold", hold)
		return nil
	case <-hctx.Done():
		lh.Cancel()
		gh.Cancel()
		why := ReasonCanceled
		if ctx.Err() != nil {
			why = ReasonStopping
		}
		return &refusal{step: 6, code: grant.RefusalRateLimited, wait: w, reason: why, hold: hold}
	}
}

func slotOf(s string) string {
	if s == "" {
		return brokerlocal.SlotDefault
	}
	return s
}

// matchAction is step 7: the request is exactly what the grant authorises.
func (e *Executor) matchAction(req *brokerv1.ExecRequest, body []byte, ck *checked) *refusal {
	g := ck.g
	mismatch := refusedCode(7, grant.RefusalRequestMismatch)
	switch a := req.GetAction().(type) {
	case *brokerv1.ExecRequest_Http:
		hr := a.Http
		if g.Act.K != grant.ActionHTTP || hr == nil {
			return mismatch
		}
		slot := slotOf(hr.GetCredentialSlot())
		if slot != slotOf(g.Act.Slot) || brokerlocal.IsAppSlot(slot) || !slices.Contains(ck.rec.Slots, slot) {
			return mismatch
		}
		upload := g.Act.Xfer == grant.XferUpload // upload.go: the body streams; rh covers the upload digest
		if !slices.Contains(manifest.Methods, hr.GetMethod()) || (!upload && hr.GetBodySize() != uint64(len(body))) ||
			uint64(len(body)) > e.maxRequest.Load() || len(hr.GetHeaders()) > MaxHeaders {
			return mismatch
		}
		h := http.Header{}
		size := uint64(0)
		for _, kv := range hr.GetHeaders() {
			size += uint64(len(kv.GetName()) + len(kv.GetValue()))
			if grant.ForbiddenHeader(kv.GetName()) || size > e.maxHeaders.Load() {
				return mismatch
			}
			h.Add(kv.GetName(), kv.GetValue())
		}
		if upload {
			if !matchUpload(hr, h, body, g) {
				return mismatch
			}
		} else if rh, err := grant.RequestHash(hr.GetMethod(), hr.GetUrl(), h, body); err != nil || !grant.EqualHash(rh, g.Act.RH) {
			return mismatch
		}
		ck.slot, ck.header = slot, h
	case *brokerv1.ExecRequest_Mcp:
		c := a.Mcp
		if g.Act.K != grant.ActionMCP || c == nil || c.GetServer() != g.Act.Srv || c.GetTool() != g.Act.Tool ||
			c.GetEgress() != g.Act.Egress || !bytes.Equal(c.GetToolDefinitionHash(), g.Act.TDH) {
			return mismatch
		}
		if (len(c.GetReply()) == 0) != (g.Act.Reply == nil) {
			return mismatch
		}
		if len(c.GetReply()) > 0 {
			h, err := grant.JSONHash(c.GetReply())
			if err != nil || !grant.EqualHash(h, g.Act.Reply) {
				return mismatch
			}
		}
		ah, err := grant.JSONHash(c.GetArguments())
		if err != nil || !grant.EqualHash(ah, g.Act.AH) {
			return mismatch
		}
	case *brokerv1.ExecRequest_Credential:
		c := a.Credential
		if g.Act.K != grant.ActionCredential || c == nil || c.GetOp() != g.Act.Op || slotOf(c.GetSlot()) != slotOf(g.Act.Slot) {
			return mismatch
		}
		slot := slotOf(c.GetSlot())
		if grant.IsStaging(c.GetOp()) {
			if e.StagingProtocol() == 0 || c.GetStagingInput() != nil && e.SealedStagingProtocol() == 0 {
				return refusedCode(7, grant.RefusalStagingUnsupported)
			}
			if _, err := stagingwire.Match(g, c); err != nil {
				return refusedCode(7, grant.RefusalBindingMismatch)
			}
			if c.GetOp() != grant.OpStagingDrop && !ck.stagingRetry {
				if !slices.Contains(ck.rec.Slots, slot) || brokerlocal.IsAppSlot(slot) {
					return mismatch
				}
				// A connection wider than the creation cap may begin: its activation leaves it within the cap as it is then
				// (state.withinCap). Refused here, a sign-in would fail for good when the host narrows the cap just before it.
			}
			ck.slot = slot
			return nil
		}
		if c.GetStaging() != nil || c.GetStagingBegin() != nil || c.GetStagingInput() != nil {
			return mismatch
		}
		if c.GetGeneration() != g.Act.Gen {
			return mismatch
		}
		if !slices.Contains(ck.rec.Slots, slot) && (c.GetOp() != state.OpDestroy || !e.c.State.Store().TakesOrders()) {
			return mismatch
		}
		// The OAuth app's client secret is used by the broker only, for the code exchange and refresh, never as a
		// bearer credential: over the tunnel it can be set (put, rotate, sealed to this broker) but no action reads,
		// probes or signs in with it (06 OAuth apps).
		if brokerlocal.IsAppSlot(slot) && c.GetOp() != state.OpPut && c.GetOp() != state.OpRotate {
			return refusedCode(7, grant.RefusalLocalOnly)
		}
		// A connection the local operator made wider than the creation cap gets its first account locally: over the
		// tunnel a gateway could pin any account no other connection holds (a silent re-consent of a second account)
		// and give it more than the cap (04 Compromised gateway, "It can still" 6; 06 Local connections).
		switch c.GetOp() {
		case state.OpPut, state.OpRotate, state.OpOAuthBegin:
			if ck.rec.Account == "" && e.widerThanCap(ck) {
				return refusedCode(7, brokerlocal.CodeWideningRequiresLocal)
			}
		}
		switch c.GetOp() {
		case state.OpPut, state.OpRotate:
			if e.c.State.Store().Managed() {
				// Its sender knows no generation, so one that arrives after a destruction would look like a new sign-in.
				return refusedCode(7, grant.RefusalLocalOnly)
			}
			if c.GetChangeId() == "" || c.GetChangeId() != g.Act.Change || !e.c.State.PendingChange(c.GetChangeId(), g.Con, slot) {
				return refusedCode(7, grant.RefusalChangeRequired)
			}
		case state.OpOAuthComplete:
			sh := sha256.Sum256([]byte(c.GetOauthState()))
			if c.GetOauthState() == "" || !grant.EqualHash(sh[:], g.Act.SH) {
				return refusedCode(7, grant.RefusalStateMismatch)
			}
		case state.OpCheck, state.OpOAuthBegin:
		case state.OpDestroy:
			// Only a managed workspace's store: nobody but its owner destroys a credential of a broker people run themselves.
			if !e.c.State.Store().TakesOrders() {
				return refusedCode(7, grant.RefusalLocalOnly)
			}
		default: // delete, disable: local operator only (06 Who can change it)
			return refusedCode(7, grant.RefusalLocalOnly)
		}
		ck.slot = slot
	case *brokerv1.ExecRequest_Mail:
		return e.matchMail(a.Mail, body, ck) // mail.go
	case *brokerv1.ExecRequest_Stream:
		c := a.Stream
		if g.Act.K != grant.ActionStream || c == nil || c.GetOp() != g.Act.Op || c.GetKind() != g.Act.Kind {
			return mismatch
		}
	default:
		return mismatch
	}
	return nil
}

// widerThanCap reports whether a connection's ceiling allows more than the broker's creation cap (or the settings can't be
// read). Record fields outside the ceiling (allow_shared_account) don't count.
func (e *Executor) widerThanCap(ck *checked) bool {
	st, err := e.c.State.Settings()
	if err != nil {
		return true
	}
	most := uint64(brokerlocal.MaxFileBytes)
	if ck.m != nil {
		most = ck.m.Manifest.FileMaxBytes()
	}
	return brokerlocal.WiderThanCap(st.CreationCap, ck.rec.Ceiling, most) // file fields count only when files are on
}

// providerRule refuses a request on a way that a rule of the service keeps such calls off (09 A provider's rule), by the
// broker's own manifest and clock. A grant that says nothing of its use counts as an agent's. An action on a stored credential
// is no request of a caller to the service: a rule never keeps one from being destroyed.
func (e *Executor) providerRule(ck *checked) *refusal {
	way := manifest.WayAPI
	switch ck.g.Act.K {
	case grant.ActionHTTP, grant.ActionMail:
	case grant.ActionMCP:
		way = manifest.WayTool
	default:
		return nil
	}
	if ck.m == nil {
		return nil
	}
	if err := state.ProviderRule(ck.m.Manifest, ck.g.Act.Use, way, e.c.Now()); err != nil {
		return &refusal{step: 8, code: state.Code(err), detail: state.ReasonOf(err)}
	}
	return nil
}

// matchRoute is step 8 for http actions: the manifest, not the gateway, says which route this is and how it is
// classified. A raw request may not carry a "_method" override (09 Raw HTTP) or a compressed body the broker can't
// look into: some stacks take "_method" as the real method, so a request classified as a read could run a write.
func (e *Executor) matchRoute(req *brokerv1.ExecRequest, body []byte, ck *checked) *refusal {
	hr := req.GetHttp()
	if r := e.providerRule(ck); r != nil {
		return r
	}
	if req.GetMail() != nil {
		return e.matchMailRoute(body, ck) // mail.go
	}
	if srv := remoteMCP(ck, req.GetMcp()); srv != nil {
		return e.matchTool(req.GetMcp(), srv, ck) // tier 2r (mcp.go)
	}
	bad := refusedCode(8, grant.RefusalRouteMismatch)
	if hr == nil {
		if ck.g.Act.K == grant.ActionMCP && ck.g.Act.Op != "" {
			return bad // an op's tool is on a server of its connector
		}
		return noFileStep(ck.g) // files.go: an MCP call is never a file step
	}
	if ck.m == nil {
		return bad
	}
	t, err := netguard.ParseURL(hr.GetUrl())
	if err != nil {
		if t, err = signedFileTarget(hr.GetUrl(), ck); err != nil { // files.go: a presigned path's own spelling
			return bad
		}
	}
	if ck.file != nil {
		ck.file.target = t // the canonical first hop, for executeFile and the receipt
	}
	bound, err := ck.m.Router.Bind(ck.rec.Config)
	if err != nil {
		return bad
	}
	g := ck.g
	var class manifest.Class
	switch g.Act.Op {
	case ceiling.OpRawHTTP:
		if r := noFileStep(g); r != nil { // files.go
			return r
		}
		if ck.slot != brokerlocal.SlotDefault {
			return bad
		}
		var ct string
		for _, kv := range hr.GetHeaders() {
			switch http.CanonicalHeaderKey(kv.GetName()) {
			case "Content-Type":
				ct = kv.GetValue()
			case "Content-Encoding":
				return bad
			}
		}
		if manifest.OverridesMethod(t.RawQuery, ct, body) {
			return bad
		}
		// A raw GET or HEAD is the read tier: it carries no body, which a service might act on (09 Raw HTTP).
		if len(body) > 0 && (hr.GetMethod() == http.MethodGet || hr.GetMethod() == http.MethodHead) {
			return bad
		}
		if class, err = bound.Classify(hr.GetMethod(), t); err != nil {
			return bad
		}
		// A raw request on an op's route runs only where the ceiling's ops cover one of the ops it matches, as the
		// typed op would: ops ["atlassian.jira.*"] keeps Confluence's op routes closed on the raw tier too.
		// A route that names the reads it returns needs all of those. A request no op route matches is the raw tier's alone.
		on := class.OnRoute()
		if on.By == manifest.ByOp && !on.RawAllowed(func(op string) bool {
			return brokerlocal.OpsAllow(ck.rec.Ceiling.Ops, op)
		}) {
			return refusedCode(8, grant.RefusalCeilingDenied)
		}
		if r := rawOnFileRoute(bound, &ck.m.Manifest, hr.GetMethod(), t, on); r != nil { // files.go
			return r
		}
		// A raw request to a route with pinned GraphQL documents is refused: the raw tier is no way around the
		// pin (manifest.Class.Pinned); such an API is reached through its typed ops.
		if on.Pinned() {
			return bad
		}
		// The rate group: the first matched op route's, else the raw tier's (manifest.RawRateGroup), so a raw
		// request to a path no op declares still charges the budget the service counts it against.
		if len(on.Matches) > 0 {
			ck.group, ck.cost = ck.m.Manifest.RawMatchRate(on.Matches)
		}
		if ck.group == "" {
			rel, _ := bound.RawPath(t) // Classify found it
			ck.group, ck.cost = ck.m.Manifest.RawRateGroup(rel), ck.m.Manifest.RawRateCost(rel)
		}
	case ceiling.OpRawGraphQL:
		if r := noFileStep(g); r != nil { // files.go
			return r
		}
		gq := ck.m.Manifest.GraphQL
		if gq == nil || ck.slot != brokerlocal.SlotDefault || hr.GetMethod() != http.MethodPost || t.RawQuery != "" {
			return bad
		}
		want, err := bound.GraphQLURL()
		if err != nil || want.String() != t.String() {
			return bad
		}
		// The broker classifies the document itself, without a schema (31 The broker classifies too): a query
		// the manifest pins is that read; a document of queries and fragments only that names no sensitive root
		// and no root of a query pattern classifying a write is a read (manifest.QueryOnly); anything else is an
		// unknown write. NotWeaker below refuses a read grant carrying anything else, so a read ceiling never
		// runs a mutation or a subscription.
		class = manifest.Class{Kind: manifest.KindWrite, By: manifest.ByDefault}
		var ct, ce string
		for _, kv := range hr.GetHeaders() {
			switch http.CanonicalHeaderKey(kv.GetName()) {
			case "Content-Type":
				if ct != "" {
					return bad
				}
				ct = kv.GetValue()
			case "Content-Encoding":
				ce = "set"
			}
		}
		if pin, ok := ck.m.Manifest.PinnedQuery(ct, ce, t.RawQuery, body); ok {
			class = manifest.Class{Kind: manifest.KindRead, Known: true, By: manifest.ByOp, Ops: []string{pin.ID}}
		} else if ck.m.Manifest.QueryOnly(ct, ce, t.RawQuery, body) {
			class = manifest.Class{Kind: manifest.KindRead, By: manifest.ByDefault}
		}
		ck.group = ck.m.Manifest.GraphQLRateGroup()
	default:
		match, r := e.matchOpRoute(bound, hr.GetMethod(), t, ck) // files.go: file routes and xfer
		if r != nil {
			return r
		}
		if r := fileRoute(g, match.Route, ck.rec.Ceiling); r != nil { // files.go
			return r
		}
		// A typed op's GET, HEAD or DELETE carries no body unless its route says delete_body (09).
		if len(body) > 0 && !manifest.BodyAllowed(match.Route) {
			return bad
		}
		if f := match.Route.Find; f != nil {
			w, err := f.Wants(body)
			if err != nil {
				return bad
			}
			ck.find = &w
		}
		// A route with pinned GraphQL documents carries one of them, or nothing is sent: a read grant on a
		// single-URL GraphQL API can't carry a mutation, whatever the gateway put in the body (manifest.CheckDocument).
		if len(match.Route.Documents) > 0 {
			var ct, ce string
			for _, kv := range hr.GetHeaders() {
				switch http.CanonicalHeaderKey(kv.GetName()) {
				case "Content-Type":
					if ct != "" {
						return bad
					}
					ct = kv.GetValue()
				case "Content-Encoding":
					ce = "set"
				}
			}
			if manifest.CheckDocument(match.Route, ct, ce, t.RawQuery, body) != nil {
				return bad
			}
		}
		class = manifest.OpClass(match.Op)
		ck.route = &match
		ck.group, ck.cost = ck.m.Manifest.CallRateGroup(match.Op, match.Route), manifest.CallRateCost(match.Op, match.Route)
	}
	eff := make([]string, len(g.Cls.Eff))
	for i, x := range g.Cls.Eff {
		eff[i] = string(x)
	}
	if manifest.NotWeaker(class, g.Cls.Kind, eff, g.Cls.Crit) != nil {
		return bad
	}
	if class.Kind == manifest.KindWrite && ck.rec.Ceiling.Access != brokerlocal.AccessReadWrite {
		return bad
	}
	ck.write = class.Kind == manifest.KindWrite || g.Cls.Kind == manifest.KindWrite
	return nil
}

// execute runs an action that passed steps 1–9, then steps 12 and 13.
func (e *Executor) execute(ctx context.Context, req *brokerv1.ExecRequest, body []byte, ck *checked, t0 time.Time) Result {
	frame := &brokerv1.ExecResult{ExecId: req.GetExecId()}
	ctx, cancel := e.deadline(ctx, req, ck.g)
	defer cancel()
	switch a := req.GetAction().(type) {
	case *brokerv1.ExecRequest_Http:
		return e.executeHTTP(ctx, a.Http, body, ck, frame, t0)
	case *brokerv1.ExecRequest_Mail:
		return e.executeMail(ctx, ck, body, frame, t0) // mail.go
	case *brokerv1.ExecRequest_Credential:
		var res *brokerv1.CredentialResult
		var err error
		if grant.IsStaging(a.Credential.GetOp()) {
			staging, ok := e.c.Credentials.(StagingCredentials)
			if !ok || !staging.StagingSupported() {
				err = &grant.Error{Code: grant.RefusalStagingUnsupported}
			} else {
				frame.Staging, err = staging.ExecStaging(ctx, ck.g, a.Credential)
			}
		} else {
			res, err = e.c.Credentials.ExecCredential(ctx, ck.g, a.Credential)
		}
		acct := ck.rec.Account
		if err != nil {
			frame.Status, frame.Refusal = brokerv1.ExecResult_REFUSED, grant.RefusalCode(err)
			if ge, ok := errors.AsType[*grant.Error](err); ok && ge.Code != grant.RefusalCeilingDenied &&
				ge.Code != grant.RefusalRateLimited { // those two have an internal reason, not a text for the caller
				frame.RefusalDetail = grant.RefusalDetail(ge.Code, ge.Reason) // state.Unreachable, state.Moved
				if ge.Code == grant.RefusalEndpointUnreachable && strings.HasPrefix(a.Credential.GetOp(), "oauth.") {
					e.c.Log.Warn("sign-in refused: the broker could not reach the service", "connection", ck.g.Con, "op", a.Credential.GetOp(),
						"detail", frame.RefusalDetail)
				}
			}
		} else {
			frame.Status, frame.Credential = brokerv1.ExecResult_OK, res
			if res.GetAccountId() != "" {
				acct = res.GetAccountId()
			}
		}
		e.sign(ctx, frame, ck, t0, 0, nil, 0, acct)
	case *brokerv1.ExecRequest_Mcp:
		if srv := remoteMCP(ck, a.Mcp); srv != nil {
			return e.executeRemoteMCP(ctx, a.Mcp, srv, ck, frame, t0) // tier 2r (mcp.go)
		}
		var res *MCPResult
		err := ErrUnavailable
		if e.c.MCP != nil {
			res, err = e.c.MCP.Call(ctx, ck.rec, ck.g, a.Mcp)
		}
		var out []byte
		scrub := 0
		if err != nil || res == nil {
			frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		} else {
			// Step 12 for tool results: the leak scan over every secret the call injected.
			_, out, scrub = e.c.Scanner.Scan(res.Injected, nil, res.Result)
			for _, s := range res.Injected {
				clear(s)
			}
			frame.Status, frame.Mcp = brokerv1.ExecResult_OK, &brokerv1.McpResult{Result: out}
		}
		e.sign(ctx, frame, ck, t0, 0, out, uint(max(scrub, 0)), ck.rec.Account)
	case *brokerv1.ExecRequest_Stream:
		err := ErrUnavailable
		if e.c.Streams != nil {
			err = e.c.Streams.Control(ctx, ck.rec, ck.g, a.Stream)
		}
		if err != nil {
			frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		}
		e.sign(ctx, frame, ck, t0, 0, nil, 0, ck.rec.Account)
	}
	return Result{Frame: frame}
}

// deadline bounds execution by the grant's lim.tmo (default 30 s, max 120 s) and the request's deadline. Both are
// wall-clock bounds on this process's work, so they use the context's clock, not Config.Now (which is for grant
// times).
func (e *Executor) deadline(ctx context.Context, req *brokerv1.ExecRequest, g grant.Grant) (context.Context, context.CancelFunc) {
	tmo := DefaultTimeout
	if g.Lim != nil && g.Lim.Tmo != nil {
		tmo = time.Duration(min(*g.Lim.Tmo, grant.MaxTimeoutMillis)) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, tmo)
	if ms := req.GetDeadlineUnixMs(); ms > 0 {
		ctx2, cancel2 := context.WithDeadline(ctx, time.UnixMilli(ms))
		return ctx2, func() { cancel2(); cancel() }
	}
	return ctx, cancel
}

// droppedResponseHeaders are dropped from responses whatever the outbound did (06 Outbound, header hygiene).
var droppedResponseHeaders = []string{"Set-Cookie", "Set-Cookie2", "Www-Authenticate", "Proxy-Authenticate",
	"Authentication-Info", "Proxy-Authentication-Info"}

func (e *Executor) executeHTTP(ctx context.Context, hr *brokerv1.HttpRequest, body []byte, ck *checked, frame *brokerv1.ExecResult, t0 time.Time) Result {
	maxb := e.responseLimit(ck)
	var redir uint64
	if lim := ck.g.Lim; lim != nil {
		if lim.Redir != nil {
			redir = *lim.Redir
		}
	}
	url, _ := grant.NormalizeURL(hr.GetUrl()) // step 7 hashed it, so it normalises
	header := ck.header.Clone()
	if ck.find != nil { // the body says which item is wanted, and that is the broker's to know
		body = nil
		header.Del("Content-Type")
	}
	resp, err := e.c.Outbound.Do(ctx, Call{RateGroup: ck.group, Grant: ck.g, Record: ck.rec, Manifest: ck.m, Route: ck.route, Slot: ck.slot,
		Method: hr.GetMethod(), URL: url, Header: header, Body: body, Write: ck.write,
		MaxResponseBytes: maxb, Redirects: redir})
	if err != nil {
		var oe *OutboundError
		code := grant.RefusalUpstreamError
		sent := true
		if errors.As(err, &oe) {
			code, sent = oe.Code, oe.Sent
		}
		switch {
		case !sent && (code == grant.RefusalFenceViolation || code == grant.RefusalSSRFBlocked || code == grant.RefusalConflict ||
			code == grant.RefusalOAuthRefreshRejected || code == grant.RefusalOAuthClientRejected ||
			code == grant.RefusalCredentialMissing || code == grant.RefusalCredentialMoved || code == grant.RefusalUseNotPermitted ||
			code == grant.RefusalProviderRule || code == grant.RefusalStoreUnavailable):
			// Only while nothing was sent: the gateway tells the caller so for these codes (06 Which refusals sent nothing).
			// Where the service refused to renew the OAuth credential, or the slot holds none for this server, only a new
			// sign-in or credential fixes it, so the gateway's health says so.
			frame.Status, frame.Refusal, frame.RefusalDetail = brokerv1.ExecResult_REFUSED, code, oe.refusalDetail()
		case sent && ck.write:
			frame.Status, frame.Refusal = brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError
		default:
			frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		}
		e.sign(ctx, frame, ck, t0, 0, nil, 0, ck.rec.Account)
		return Result{Frame: frame}
	}
	defer func() {
		for _, s := range resp.Injected {
			clear(s)
		}
	}()
	status := uint(max(resp.Status, 0))
	acct := ck.rec.Account
	if resp.Account != "" {
		acct = resp.Account
	}
	// Step 12: size, compression, leak scan, account. The request reached the service: for a write, a failed
	// check here is an unknown outcome (the write may well have happened), never REFUSED or FAILED, which tell the
	// gateway that nothing was executed. The refusal code still says which check failed.
	after := func(st brokerv1.ExecResult_Status, code string) Result {
		if ck.write {
			st = brokerv1.ExecResult_UNKNOWN_OUTCOME
		}
		frame.Status, frame.Refusal = st, code
		e.sign(ctx, frame, ck, t0, status, nil, 0, acct)
		return Result{Frame: frame}
	}
	if resp.Truncated || int64(len(resp.Body)) > maxb {
		return after(brokerv1.ExecResult_REFUSED, grant.RefusalResponseTooLarge)
	}
	rbody, code := decodeBody(resp.Header, resp.Body, maxb, ck.m.Manifest.Limits != nil && ck.m.Manifest.Limits.Decompress)
	switch code {
	case "":
		resp.Body = rbody
	case grant.RefusalResponseTooLarge:
		return after(brokerv1.ExecResult_REFUSED, code)
	default:
		return after(brokerv1.ExecResult_FAILED, code)
	}
	if ck.route != nil && ck.route.Route.Account != "" && ck.rec.Account != "" && resp.Status >= 200 && resp.Status < 300 {
		got, ok := AccountID(resp.Body, []string{ck.route.Route.Account}, ck.m.Manifest.Account != nil && ck.m.Manifest.Account.Lower)
		if !ok || got != ck.rec.Account {
			return after(brokerv1.ExecResult_REFUSED, grant.RefusalAccountMismatch)
		}
	}
	if ck.find != nil {
		resp.Body = ck.route.Route.Find.Answer(resp.Body, *ck.find)
	}
	h := resp.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	for _, k := range droppedResponseHeaders {
		h.Del(k)
	}
	h.Del("Content-Encoding") // the body is decoded (decodeBody)
	h.Del("Transfer-Encoding")
	h.Del("Content-Length")
	h, out, scrub := e.c.Scanner.Scan(resp.Injected, h, resp.Body)
	frame.Status = brokerv1.ExecResult_OK
	frame.Http = &brokerv1.HttpResponse{Status: uint32(status), BodySize: uint64(len(out))} //nolint:gosec // G115: HTTP status
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			frame.Http.Headers = append(frame.Http.Headers, &brokerv1.Header{Name: k, Value: v})
		}
	}
	e.sign(ctx, frame, ck, t0, status, out, uint(max(scrub, 0)), acct)
	return Result{Frame: frame, Body: out}
}

// sign is step 13: the receipt for a grant that passed steps 1 and 2, appended to the receipt log. If the log can't
// be written the answer goes out without a receipt; reconciliation shows the gap.
func (e *Executor) sign(ctx context.Context, frame *brokerv1.ExecResult, ck *checked, t0 time.Time, status uint, body []byte, scrub uint, acct string) {
	g := ck.g
	out := receiptOutOK
	switch frame.GetStatus() {
	case brokerv1.ExecResult_REFUSED:
		out = receiptOutRefused
	case brokerv1.ExecResult_FAILED:
		out = receiptOutFailed
	case brokerv1.ExecResult_UNKNOWN_OUTCOME:
		out = receiptOutUnknown
	}
	respd := sha256.Sum256(body)
	r := grant.Receipt{Gid: g.Gid, Call: g.Call, RH: actionHash(g), St: status, Out: out, Ref: frame.GetRefusal(),
		Acct: acct, RespD: respd[:], T0: ms(t0), T1: ms(e.c.Now()), Scrub: scrub}
	// The receipt is signed even if the caller went away: the action may have happened.
	signed, opening, err := e.c.Receipts.AppendOpened(context.WithoutCancel(ctx), receipts.ForGrant(r, g)) // op and con
	if err == nil {
		frame.Receipt, frame.ReceiptOpening = signed, openingFrame(opening)
	}
}

// openingFrame is a receipt's opening as the gateway is sent it, nil for a receipt without one.
func openingFrame(o *grant.ReceiptOpening) *brokerv1.ReceiptOpening {
	if o == nil {
		return nil
	}
	return &brokerv1.ReceiptOpening{Salt: o.Salt, Rh: o.RH, Respd: o.RespD, Acct: o.Acct, Hosts: o.Hosts}
}

func ms(t time.Time) uint64 { return uint64(max(t.UnixMilli(), 0)) }

// actionHash is the receipt's rh: the grant's request hash for http, the argument hash for mcp, and for other
// actions SHA-256 of the grant's deterministic action encoding.
func actionHash(g grant.Grant) []byte {
	switch {
	case len(g.Act.RH) == 32:
		return g.Act.RH
	case len(g.Act.AH) == 32:
		return g.Act.AH
	}
	b, err := brokerlocal.Marshal(g.Act)
	if err != nil {
		b = nil
	}
	h := sha256.Sum256(append([]byte("kelso-act-v1"), b...))
	return h[:]
}

// retryAfterMs is a refusal's wait in whole milliseconds, rounded up, for ExecResult.retry_after_ms.
func retryAfterMs(d time.Duration) uint32 {
	if d <= 0 {
		return 0
	}
	return uint32(min((d+time.Millisecond-1)/time.Millisecond, math.MaxUint32))
}

// StagingProtocol is advertised only when the configured credential executor can keep staged credentials unusable.
func (e *Executor) StagingProtocol() uint32 {
	if s, ok := e.c.Credentials.(StagingCredentials); ok && s.StagingSupported() {
		return grant.StagingProtocol
	}
	return 0
}

// SealedStagingProtocol never opens ordinary credential.put on a pool store.
func (e *Executor) SealedStagingProtocol() uint32 {
	if s, ok := e.c.Credentials.(interface{ SealedStagingSupported() bool }); ok && s.SealedStagingSupported() {
		return grant.SealedStagingProtocol
	}
	return 0
}
