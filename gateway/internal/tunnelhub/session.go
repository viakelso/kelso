package tunnelhub

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/tunnelwire"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// session is one live Connect stream.
type session struct {
	h       *Hub
	wsp     core.WorkspaceID
	brk     core.BrokerID
	group   string
	ca      *x509.Certificate // the broker CA that verified the chain the session was opened with
	hello   *brokerv1.Hello
	attempt uint64 // the number of the attempt that opened it (refusals.go)
	run     int64  // the number of the broker's run (broker_runs), 0 when its Hello names none
	poolRun string // of a pool's store: the pool's run whose permit opened it
	// manifests are the connector manifest versions the broker announced in its Hello (id → version).
	manifests map[string]string

	send chan *brokerv1.GatewayFrame
	done chan struct{}
	once sync.Once

	mu    sync.Mutex
	execs map[string]*pending
	// assembling is the announced size of the response bodies being assembled (pending.held): at most
	// tunnelwire.Window of the hub's MaxResponse, so a session's memory stays within what is in flight.
	assembling uint64
	changes    map[string]proposed
	numbers    map[string]chan *brokerv1.EntryNumber // who waits for a number, by request id
	streams    streamTable                           // streamed executions (stream.go)
	uploads    map[string]*uploadCredit              // the request-side credit of each upload in flight (upload.go)
	// approverCreds are the credential ids the broker reported pinned in its last StateReport (26 Pinned
	// approvers); nil until one arrives.
	approverCreds [][]byte
	// management is what the broker reported of its management mode and locks (27); zero until one arrives.
	management Management
	// installMode is what the broker last reported (Hub.InstallMode); "" until it did.
	installMode appuse.Mode
	records     *records // the records to ask the broker for (records.go)
}

// pending is an execution waiting for its result and response body.
type pending struct {
	result *brokerv1.ExecResult
	body   []byte
	seq    uint32
	out    chan core.ExecResult // buffered 1
	failed bool                 // the response body broke the protocol
	whole  bool                 // the response body arrived to its end
	held   uint64               // the body size counted in session.assembling until the body is done
	copies uint64               // how many times its size the body counts in Hub.responses (core.AnswerCopies)
	memory uint64               // what is counted there until whoever asked has been answered
}

func newSession(h *Hub, p peer, group string, hello *brokerv1.Hello) *session {
	manifests := map[string]string{}
	for _, m := range manifestRefs(hello.GetManifests()) {
		if m.ID != "" {
			manifests[m.ID] = m.Version
		}
	}
	return &session{h: h, wsp: p.wsp, brk: p.brk, ca: p.ca, group: group, hello: hello, manifests: manifests,
		send: make(chan *brokerv1.GatewayFrame, sendBuffer), done: make(chan struct{}),
		execs: map[string]*pending{}, changes: map[string]proposed{}, numbers: map[string]chan *brokerv1.EntryNumber{}, records: newRecords()}
}

func (s *session) key() sessionKey { return sessionKey{s.wsp, s.brk} }

// ended reports whether the session was closed.
func (s *session) ended() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *session) close() { s.once.Do(func() { close(s.done) }) }

func (s *session) inflight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.execs)
}

var errClosed = errors.New("tunnelhub: session ended")

// enqueue queues a frame for the stream; it fails when the session ended or ctx is done.
func (s *session) enqueue(ctx context.Context, f *brokerv1.GatewayFrame) error {
	select {
	case <-s.done:
		return errClosed
	default:
	}
	select {
	case s.send <- f:
		return nil
	case <-s.done:
		return errClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func unknownOutcome(id string) core.ExecResult {
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: id, Status: brokerv1.ExecResult_UNKNOWN_OUTCOME,
		Refusal: "tunnel_dropped"}}
}

// begin registers the execution id of ctx's request, with cr for an upload, or refuses it before anything is sent. Every
// execution whose answer is assembled here begins with it and ends with finish.
func (s *session) begin(ctx context.Context, id string, cr *uploadCredit) (*pending, error) {
	p := &pending{out: make(chan core.ExecResult, 1), copies: uint64(core.AnswerCopies(ctx))} //nolint:gosec // G115: a few
	small := p.counts(tunnelwire.SmallBody)
	if err := s.h.responses.admit(s.wsp, small); err != nil {
		return nil, err
	}
	begun := false
	defer func() {
		if !begun {
			s.h.responses.give(s.wsp, small)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.execs[id]; dup {
		return nil, kelso.New(problem.Internal, "")
	}
	if s.full() {
		return nil, inflightLimited()
	}
	begun, p.memory = true, small
	s.execs[id] = p
	if cr != nil {
		if s.uploads == nil {
			s.uploads = map[string]*uploadCredit{}
		}
		s.uploads[id] = cr
	}
	return p, nil
}

// full reports, with s.mu held, whether the broker has as many calls and streams in flight as it takes, and at most
// maxInflightCap: what a broker says of itself, or leaves out, doesn't lift the gateway's own limit.
func (s *session) full() bool {
	most := s.hello.GetMaxInflight()
	if most == 0 || most > maxInflightCap {
		most = maxInflightCap
	}
	return len(s.execs)+s.streams.len() >= int(most)
}

// counts is what an answer of size bytes counts in the response memory. An execution that doesn't say how many copies are
// made of its answer counts the most.
func (p *pending) counts(size uint64) uint64 {
	if p.copies == 0 {
		return core.MCPCopies * size
	}
	return p.copies * size
}

func (s *session) execute(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	id := req.Exec.GetExecId()
	p, err := s.begin(ctx, id, nil)
	if err != nil {
		return core.ExecResult{}, err
	}
	defer s.finish(ctx, id, p)
	if err := s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: req.Exec}}); err != nil {
		if errors.Is(err, errClosed) {
			return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "the broker disconnected")
		}
		return core.ExecResult{}, err
	}
	// From here the broker may act on the request: a drop is an unknown outcome.
	body := req.Body
	for seq := uint32(0); len(body) > 0; seq++ {
		n := min(len(body), ChunkSize)
		f := &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Body{Body: &brokerv1.ExecBody{ExecId: id, Seq: seq,
			Data: body[:n], Last: n == len(body)}}}
		if err := s.enqueue(ctx, f); err != nil {
			if errors.Is(err, errClosed) {
				return unknownOutcome(id), nil
			}
			return core.ExecResult{}, err
		}
		body = body[n:]
	}
	select {
	case r := <-p.out:
		return r, nil
	case <-s.done:
		select {
		case r := <-p.out:
			return r, nil
		default:
		}
		return unknownOutcome(id), nil
	case <-ctx.Done():
		// Best effort: the broker drops the request if its body is still arriving, otherwise it runs to the end.
		cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		cancel()
		_ = s.enqueue(cctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Cancel{Cancel: &brokerv1.Cancel{ExecId: id}}})
		return core.ExecResult{}, ctx.Err()
	}
}

func (s *session) propose(ctx context.Context, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error) {
	ch := make(chan *brokerv1.ChangeOutcome, 1)
	s.mu.Lock()
	if _, dup := s.changes[p.GetChangeId()]; dup {
		s.mu.Unlock()
		return core.ChangeOutcome{}, kelso.New(problem.Conflict, "change proposal in flight")
	}
	s.changes[p.GetChangeId()] = proposed{ch: ch, con: p.GetConnectionId()}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.changes, p.GetChangeId())
		s.mu.Unlock()
		s.records.unpark(p.GetConnectionId())
	}()
	if err := s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Change{Change: p}}); err != nil {
		if errors.Is(err, errClosed) {
			return core.ChangeOutcome{}, kelso.New(problem.BrokerUnavailable, "the broker disconnected")
		}
		return core.ChangeOutcome{}, err
	}
	select {
	case o := <-ch:
		return core.ChangeOutcome{ChangeOutcome: o, Run: s.run}, nil
	case <-s.done:
		return core.ChangeOutcome{}, kelso.New(problem.UnknownOutcome, "the broker disconnected before answering the change")
	case <-ctx.Done(): // the broker has the change and may still make it
		return core.ChangeOutcome{}, kelso.Wrap(problem.UnknownOutcome, ctx.Err(), "the broker's answer to the change was not awaited")
	}
}

// entryNumber asks the broker for a number. Asking again is harmless, so a missing answer is no unknown outcome.
func (s *session) entryNumber(ctx context.Context, con, slot string) (*brokerv1.EntryNumber, error) {
	id, ch := rand.Text(), make(chan *brokerv1.EntryNumber, 1)
	s.mu.Lock()
	s.numbers[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.numbers, id)
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, entryNumberTimeout)
	defer cancel()
	err := s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_EntryNumberRequest{
		EntryNumberRequest: &brokerv1.EntryNumberRequest{RequestId: id, ConnectionId: con, Slot: slot}}})
	if err == nil {
		select {
		case n := <-ch:
			return n, nil
		case <-s.done:
		case <-ctx.Done():
		}
	}
	return nil, kelso.New(problem.BrokerUnavailable, "the broker didn't answer")
}

// onEntryNumber hands the broker's answer to whoever waits for it.
func (s *session) onEntryNumber(n *brokerv1.EntryNumber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ch := s.numbers[n.GetRequestId()]; ch != nil {
		delete(s.numbers, n.GetRequestId())
		ch <- n
	}
}

// onResult records an execution result; without a response body it completes the execution.
func (s *session) onResult(r *brokerv1.ExecResult) error {
	if st := s.streams.get(r.GetExecId()); st != nil { // stream.go
		return st.onResult(r)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.execs[r.GetExecId()]
	if p == nil || p.result != nil {
		return nil // a late or cancelled execution: nobody waits for it
	}
	p.result = r
	maxr := s.h.cfg.MaxResponse
	size := bodySize(r, maxr)
	inline := uint64(len(r.GetMcp().GetResult())) // an answer inside the result itself, at most a frame
	if size > maxr || s.assembling+tunnelwire.Counted(size) > tunnelwire.Window(maxr) ||
		!s.h.responses.take(s.wsp, p.memory, p.counts(max(size, inline))) {
		// Too large to assemble, beyond the session's window of bodies in transit (a broker that keeps to
		// Welcome.max_response_body never sends one past it), or more than its workspace's part of the gateway's used-up
		// response memory (shares.go): this execution alone fails, with response_too_large; its chunks are dropped as
		// they come (p.failed) and the session, with every other execution on it, goes on.
		// The broker ran the call (its receipt says so), so an OK answer lost here is UNKNOWN_OUTCOME: a write may
		// have changed something, and the audit's reconciliation settles it from the receipt instead of reading
		// REFUSED beside an ok receipt.
		if size <= maxr {
			s.h.cfg.Log.Warn("tunnel: a response body beyond the session's window or the gateway's response memory",
				"workspace", s.wsp, "broker", s.brk, "size", size, "assembling", s.assembling)
		}
		p.failed = true
		st, code := r.GetStatus(), r.GetRefusal()
		if st == brokerv1.ExecResult_OK {
			st, code = brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalResponseTooLarge
		}
		deliver(p, core.ExecResult{Result: &brokerv1.ExecResult{ExecId: r.GetExecId(), Status: st, Refusal: code,
			Receipt: r.GetReceipt(), ReceiptOpening: r.GetReceiptOpening()}})
		return nil
	}
	p.memory = p.counts(max(size, inline))
	if size == 0 {
		p.whole = true
		deliver(p, core.ExecResult{Result: r})
		return nil
	}
	p.held = tunnelwire.Counted(size)
	s.assembling += p.held
	return nil
}

// release returns an execution's share of the session's window (with s.mu held): its body is done, failed or no
// longer awaited.
func (s *session) release(p *pending) {
	s.assembling -= p.held
	p.held = 0
}

// finish ends the execution of id. A body that arrived whole is now its caller's, and stays counted until the request it
// was for has been answered.
func (s *session) finish(ctx context.Context, id string, p *pending) {
	s.mu.Lock()
	delete(s.execs, id)
	delete(s.uploads, id)
	s.release(p)
	n, whole := p.memory, p.whole
	s.mu.Unlock()
	give := func() { s.h.responses.give(s.wsp, n) }
	switch {
	case n == 0:
	case whole:
		core.UntilAnswered(ctx, give)
	default:
		give()
	}
}

// onBody appends a response body chunk; chunks must arrive in order and add up to the announced size.
func (s *session) onBody(b *brokerv1.ExecBody) error {
	if st := s.streams.get(b.GetExecId()); st != nil { // stream.go
		return st.onBody(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.execs[b.GetExecId()]
	if p == nil || p.failed {
		return nil
	}
	if p.result == nil || b.GetSeq() != p.seq || len(b.GetData()) > ChunkSize {
		p.failed = true
		s.release(p)
		deliver(p, unknownOutcome(b.GetExecId()))
		return errors.New("tunnelhub: response body out of order")
	}
	size := bodySize(p.result, s.h.cfg.MaxResponse)
	if uint64(len(p.body))+uint64(len(b.GetData())) > size {
		p.failed = true
		s.release(p)
		deliver(p, unknownOutcome(b.GetExecId()))
		return errors.New("tunnelhub: response body larger than announced")
	}
	p.seq++
	p.body = append(p.body, b.GetData()...)
	if b.GetLast() {
		s.release(p)
		if uint64(len(p.body)) != size {
			p.failed = true
			deliver(p, unknownOutcome(b.GetExecId()))
			return errors.New("tunnelhub: response body shorter than announced")
		}
		p.whole = true
		if m := p.result.GetMcp(); m.GetResultSize() > 0 {
			// An MCP answer that followed in chunks: it is the result's again, as if it had come inline.
			p.result.Mcp = &brokerv1.McpResult{Result: p.body}
			deliver(p, core.ExecResult{Result: p.result})
			return nil
		}
		deliver(p, core.ExecResult{Result: p.result, Body: p.body})
	}
	return nil
}

// bodySize is the size of the body that follows a result in ExecBody frames: the HTTP response's, a mail verb's
// result (MailResponse.body_size), or an MCP answer's (McpResult.result_size). A result never announces two: one
// that does reads as larger than maxr.
func bodySize(r *brokerv1.ExecResult, maxr uint64) uint64 {
	if n := r.GetMcp().GetResultSize(); n > 0 {
		if r.GetHttp().GetBodySize() > 0 {
			return maxr + 1 // contradictory: refused alone, like an oversized one
		}
		return n
	}
	if n := r.GetMail().GetBodySize(); n > 0 { // a mail verb's result JSON (ADR-0060)
		if r.GetHttp().GetBodySize() > 0 {
			return maxr + 1
		}
		return n
	}
	return r.GetHttp().GetBodySize()
}

func deliver(p *pending, r core.ExecResult) {
	select {
	case p.out <- r:
	default:
	}
}

// proposed is a change whose outcome a caller of propose waits for.
type proposed struct {
	ch  chan *brokerv1.ChangeOutcome
	con string // the connection it changes, "" for none
}

// onChanges hands change outcomes to the proposals waiting for them.
func (s *session) onChanges(cs []*brokerv1.ChangeOutcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range cs {
		if p, ok := s.changes[c.GetChangeId()]; ok && c.GetChangeId() != "" {
			select {
			case p.ch <- c:
			default:
			}
		}
	}
}

// awaited are the connections among cs whose change a caller of propose waits for.
func (s *session) awaited(cs []*brokerv1.ChangeOutcome) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]bool{}
	for _, c := range cs {
		if _, ok := s.changes[c.GetChangeId()]; ok {
			out[c.GetId()] = true
		}
	}
	return out
}

// setApproverCreds records the pinned credential ids a StateReport carried (26 Pinned approvers). An older broker
// sends none and stays "unknown"; at most brokerlocal.MaxApprovers well-formed ids are kept.
func (s *session) setApproverCreds(creds [][]byte) {
	out := make([][]byte, 0, len(creds))
	for _, c := range creds {
		if len(out) == brokerlocal.MaxApprovers {
			break
		}
		if len(c) > 0 && len(c) <= passkey.MaxCredentialID {
			out = append(out, slices.Clone(c))
		}
	}
	s.mu.Lock()
	s.approverCreds = out
	s.mu.Unlock()
}

// Management is what a broker reports of its management (27 Broker management modes and locks, ADR-0039): the mode
// and the locks. The gateway uses it to choose a broker and explain refusals; the broker enforces it regardless.
type Management struct {
	Mode  string          // remote, confirmed or local; remote for a broker before 27, local for one it doesn't know
	Locks map[string]Lock // by connection id
	// Credentials is what fills each connection's credential slots, by connection id, as the broker last reported
	// (metadata only); nil from a broker that reports none.
	Credentials map[string][]CredentialSlot
}

// CredentialSlot is a slot's stored credential as the broker reported it: its kind ("token", "oauth2", "app"), when
// its access token expires (zero: never) and when it was stored (a put, a sign-in or a renewal).
type CredentialSlot struct {
	Slot      string
	Kind      string
	ExpiresAt time.Time
	StoredAt  time.Time
	Variant   string // the manifest's OAuth variant a sign-in ran; empty when the broker doesn't say
}

// variantID is the form of a manifest's variant id: a report's other text isn't passed on.
var variantID = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// maxReportedSlots bounds the credential slots kept per broker.
const maxReportedSlots = 4 * brokerlocal.MaxLocks

// Lock is a connection's lock as the broker reported it: a ceiling-shaped maximum, and whether it is full (the
// gateway may then only narrow or disable). A maximum the gateway can't decode reads as a full lock with no Max.
type Lock struct {
	Max  *brokerlocal.Ceiling
	Full bool
}

// Lock returns the lock on connection con.
func (m Management) Lock(con string) (Lock, bool) {
	l, ok := m.Locks[con]
	return l, ok
}

// managementOf reads the mode and locks of a StateReport. An empty mode is remote (a broker before 27 enforces
// none); a mode this gateway doesn't know is shown as the strictest, local. Malformed ids are dropped, at most
// brokerlocal.MaxLocks locks are kept, and a maximum that doesn't decode is a full lock.
func managementOf(mode string, locks []*brokerv1.ConnectionLock) Management {
	switch {
	case mode == "":
		mode = brokerlocal.ModeRemote
	case !brokerlocal.ValidMode(mode):
		mode = brokerlocal.ModeLocal
	}
	out := Management{Mode: mode, Locks: make(map[string]Lock, min(len(locks), brokerlocal.MaxLocks))}
	for _, l := range locks {
		if len(out.Locks) == brokerlocal.MaxLocks {
			break
		}
		id := l.GetConnectionId()
		if !strings.HasPrefix(id, "con_") || len(id) > 132 {
			continue
		}
		lk := Lock{Full: l.GetFull()}
		if c, err := brokerlocal.DecodeCeiling(l.GetMax()); err == nil {
			lk.Max = &c
		} else {
			lk.Full = true
		}
		out.Locks[id] = lk
	}
	return out
}

// setManagement records the mode and locks a StateReport carried.
func (s *session) setManagement(mode string, locks []*brokerv1.ConnectionLock, creds []*brokerv1.CredentialSlotState) {
	m := managementOf(mode, locks)
	m.Credentials = credentialSlotsOf(creds)
	s.mu.Lock()
	s.management = m
	s.mu.Unlock()
}

// setInstallMode records the mode a StateReport carried. A broker before the field can't be hosted.
func (s *session) setInstallMode(reported string) {
	mode := appuse.Hosted
	if reported == "" || reported == string(appuse.Standalone) {
		mode = appuse.Standalone
	}
	s.mu.Lock()
	s.installMode = mode
	s.mu.Unlock()
}

// credentialSlotsOf keeps the well-formed slot states of a report, at most maxReportedSlots.
func credentialSlotsOf(cs []*brokerv1.CredentialSlotState) map[string][]CredentialSlot {
	if len(cs) == 0 {
		return nil
	}
	out := map[string][]CredentialSlot{}
	n := 0
	for _, c := range cs {
		id, slot, kind := c.GetConnectionId(), c.GetSlot(), c.GetKind()
		if n == maxReportedSlots || !strings.HasPrefix(id, "con_") || len(id) > 132 || slot == "" || len(slot) > 63 ||
			len(kind) > 16 {
			continue
		}
		cs := CredentialSlot{Slot: slot, Kind: kind}
		if t := c.GetExpiresAtUnix(); t > 0 {
			cs.ExpiresAt = time.Unix(t, 0).UTC()
		}
		if t := c.GetStoredAtUnix(); t > 0 {
			cs.StoredAt = time.Unix(t, 0).UTC()
		}
		if v := c.GetVariant(); len(v) <= 64 && variantID.MatchString(v) {
			cs.Variant = v
		}
		out[id] = append(out[id], cs)
		n++
	}
	return out
}
