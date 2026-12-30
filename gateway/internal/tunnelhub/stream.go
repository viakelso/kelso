package tunnelhub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Streamed executions (25 Streaming; tunnel.proto ExecResult.stream, ExecTrailer, BodyCredit). A file step's answer is
// not assembled: the broker sends ExecResult{stream: true} with the status and allowlisted headers, then the body in
// ExecBody frames of at most ChunkSize within the credit (credit.go), the last one with last = true, then exactly one
// ExecTrailer with the outcome, the body's size and SHA-256, the hosts of every hop and the receipt (directly after the
// ExecResult for an empty body). The gateway reads the body as it arrives through Stream, which checks the order, the
// sizes and the digest against the trailer: a broker that breaks the protocol ends its session (as for assembled
// bodies), and a stream that ends without a trailer is cut, never complete.

// ErrStreamCut is the error a Stream's Read returns when the transfer ended without its trailer: the tunnel dropped,
// the stream was closed, or the broker broke the protocol.
var ErrStreamCut = errors.New("tunnelhub: streamed transfer cut")

// streamTable holds a session's streamed executions by exec id.
type streamTable struct {
	mu sync.Mutex
	m  map[string]*Stream
}

func (t *streamTable) get(id string) *Stream {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[id]
}

func (t *streamTable) add(st *Stream) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]*Stream{}
	}
	if _, dup := t.m[st.id]; dup {
		return false
	}
	t.m[st.id] = st
	return true
}

func (t *streamTable) remove(st *Stream) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m[st.id] == st {
		delete(t.m, st.id)
	}
}

func (t *streamTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

// FileProtocol returns a connected broker's Hello.file_protocol; ok is false when it isn't connected.
func (h *Hub) FileProtocol(wsp core.WorkspaceID, brk core.BrokerID) (uint32, bool) {
	s, err := h.session(wsp, brk)
	if err != nil {
		return 0, false
	}
	return s.hello.GetFileProtocol(), true
}

// ExecuteStream sends one file step and returns its stream once the broker's ExecResult arrived (by the request's
// deadline_unix_ms, or ctx). The result may be a refusal or a failure without a body (Result().GetStream() false:
// the stream is then already finished). The caller reads the body with Read and must Close the stream; closing an
// unfinished stream cancels the execution at the broker. A grant with xfer goes only to a broker whose
// Hello.file_protocol is 1 (broker_upgrade_needed otherwise, before anything is sent).
func (h *Hub) ExecuteStream(ctx context.Context, req core.ExecRequest) (*Stream, error) {
	if req.Exec == nil || req.Exec.GetExecId() == "" || len(req.Body) > 0 {
		return nil, kelso.New(problem.Internal, "")
	}
	s, err := h.session(req.Workspace, req.Broker)
	if err != nil {
		return nil, err
	}
	if err := filePeer(req.Exec.GetGrant(), s.hello.GetFileProtocol()); err != nil {
		return nil, err
	}
	return s.executeStream(ctx, req)
}

// beginStream registers st, or refuses it before anything is sent. It looks for a place and takes it under one lock, as
// begin does: otherwise a call or another stream could take the broker's last place in between.
func (s *session) beginStream(st *Stream) error {
	if err := s.h.responses.admit(s.wsp, streamMemory); err != nil {
		return err
	}
	err := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, dup := s.execs[st.id]; dup {
			return kelso.New(problem.Internal, "")
		}
		if s.full() {
			return inflightLimited()
		}
		if !s.streams.add(st) {
			return kelso.New(problem.Internal, "")
		}
		return nil
	}()
	if err != nil {
		st.giveMemory()
	}
	return err
}

func (s *session) executeStream(ctx context.Context, req core.ExecRequest) (*Stream, error) {
	id := req.Exec.GetExecId()
	st := &Stream{s: s, id: id, head: make(chan *brokerv1.ExecResult, 1), wake: make(chan struct{}, 1),
		cr: newCredit(), sum: sha256.New()}
	if err := s.beginStream(st); err != nil {
		return nil, err
	}
	if err := s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: req.Exec}}); err != nil {
		s.streams.remove(st)
		st.giveMemory()
		if errors.Is(err, errClosed) {
			return nil, kelso.New(problem.BrokerUnavailable, "the broker disconnected")
		}
		return nil, err
	}
	// From here the broker may act on the request.
	var timeout <-chan time.Time
	if ms := req.Exec.GetDeadlineUnixMs(); ms > 0 {
		t := time.NewTimer(time.Until(time.UnixMilli(ms)))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-st.head:
		return st, nil
	case <-s.done:
		select {
		case <-st.head:
			return st, nil
		default:
		}
		// The tunnel dropped after the request went out: a download is a read, so the caller sees the broker's
		// unknown outcome as a failure without a body.
		st.mu.Lock()
		st.result = unknownOutcome(id).Result
		st.mu.Unlock()
		s.streams.remove(st)
		st.giveMemory()
		return st, nil
	case <-timeout:
		st.Close()
		return nil, context.DeadlineExceeded
	case <-ctx.Done():
		st.Close()
		return nil, ctx.Err()
	}
}

// Stream is one streamed execution. It implements core.FileSource: Read returns the body in order and io.EOF after
// a complete transfer whose trailer is OK; Trailer and End describe it. Read is for one goroutine; Close may be
// called from any.
type Stream struct {
	s    *session
	id   string
	head chan *brokerv1.ExecResult
	wake chan struct{}

	mu      sync.Mutex
	result  *brokerv1.ExecResult
	buf     [][]byte
	cr      credit
	seq     uint32
	last    bool
	trailer *brokerv1.ExecTrailer
	sum     hash.Hash // SHA-256 of the body received
	err     error     // the stream was cut
	closed  bool
	memory  sync.Once // its part of Hub.responses is given back once
}

// giveMemory gives back what the stream counts in Hub.responses, when nothing of its body is buffered any more: its
// reader took the last of it, or the stream was cut or closed. Not when the broker is done: a slow reader's file may have
// arrived long before.
func (st *Stream) giveMemory() {
	st.memory.Do(func() { st.s.h.responses.give(st.s.wsp, streamMemory) })
}

var _ core.FileSource = (*Stream)(nil)

// Result is the broker's ExecResult: the status, the HTTP status and allowlisted headers (http.body_size is 0 and
// receipt is empty for a stream; both come in the trailer).
func (st *Stream) Result() *brokerv1.ExecResult {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.result
}

// End is the broker's ExecTrailer once it arrived, nil before (or for a result without a stream).
func (st *Stream) End() *brokerv1.ExecTrailer {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.trailer
}

// Received is the number of body bytes received so far.
func (st *Stream) Received() uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.cr.received
}

// Trailer implements core.FileSource: the trailer's size, digest and hosts, once the body was read to its end and
// the trailer says OK.
func (st *Stream) Trailer() (core.FileTrailer, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	t := st.trailer
	if t == nil || st.err != nil || len(st.buf) > 0 || t.GetStatus() != brokerv1.ExecResult_OK {
		return core.FileTrailer{}, false
	}
	var out core.FileTrailer
	out.Size = t.GetBodySize()
	copy(out.SHA256[:], t.GetBodySha256())
	out.Hosts = slices.Clone(t.GetHosts())
	return out, true
}

// TrailerError is what Read returns after a trailer whose status isn't OK: the broker's status and refusal code.
type TrailerError struct {
	Status  brokerv1.ExecResult_Status
	Refusal string
}

func (e *TrailerError) Error() string {
	return "tunnelhub: streamed transfer ended " + e.Status.String() + " " + e.Refusal
}

// Read implements io.Reader. It blocks until body bytes, the end, a cut or Close.
func (st *Stream) Read(p []byte) (int, error) {
	for {
		st.mu.Lock()
		if len(st.buf) > 0 && len(p) > 0 {
			n := copy(p, st.buf[0])
			if n == len(st.buf[0]) {
				st.buf[0] = nil
				st.buf = st.buf[1:]
			} else {
				st.buf[0] = st.buf[0][n:]
			}
			grant := st.cr.consume(n)
			done := st.trailer != nil
			read := done && len(st.buf) == 0
			st.mu.Unlock()
			if read {
				st.giveMemory()
			}
			if grant > 0 && !done {
				st.sendCredit(grant)
			}
			return n, nil
		}
		switch {
		case st.err != nil:
			err := st.err
			st.mu.Unlock()
			return 0, err
		case len(p) == 0:
			st.mu.Unlock()
			return 0, nil
		case st.trailer != nil:
			t := st.trailer
			st.mu.Unlock()
			if t.GetStatus() == brokerv1.ExecResult_OK {
				return 0, io.EOF
			}
			return 0, &TrailerError{Status: t.GetStatus(), Refusal: t.GetRefusal()}
		case st.result != nil && !st.result.GetStream():
			st.mu.Unlock()
			return 0, io.EOF // no body: a refusal or failure the caller reads from Result
		}
		st.mu.Unlock()
		select {
		case <-st.wake:
		case <-st.s.done:
			st.fail(ErrStreamCut)
		}
	}
}

// sendCredit tells the broker it may send n more bytes. Best effort: a session that ended cuts the stream anyway.
func (st *Stream) sendCredit(n uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = st.s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_BodyCredit{
		BodyCredit: &brokerv1.BodyCredit{ExecId: st.id, Bytes: n}}})
}

// Close ends the stream. An unfinished stream is cancelled at the broker (Cancel{exec_id}: it closes the upstream
// and ends with a trailer failed, canceled, which nobody reads any more) and cut for its reader.
func (st *Stream) Close() {
	st.mu.Lock()
	finished := st.trailer != nil || (st.result != nil && !st.result.GetStream()) || st.err != nil
	already := st.closed
	st.closed = true
	st.mu.Unlock()
	if already {
		return
	}
	st.s.streams.remove(st)
	st.giveMemory()
	if !finished {
		st.fail(ErrStreamCut)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = st.s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Cancel{
			Cancel: &brokerv1.Cancel{ExecId: st.id}}})
	}
}

// fail cuts the stream with err (the first cut wins) and wakes its reader.
func (st *Stream) fail(err error) {
	st.mu.Lock()
	if st.err == nil {
		st.err = err
		st.buf = nil
	}
	st.mu.Unlock()
	st.giveMemory()
	st.notify()
}

func (st *Stream) notify() {
	select {
	case st.wake <- struct{}{}:
	default:
	}
}

// errStream is a broken streaming protocol: the session ends, as for an assembled body out of order.
func errStream(what string) error { return errors.New("tunnelhub: stream: " + what) }

// onResult takes the stream's ExecResult. A result without stream finishes the stream at once (a refusal or a
// failure before any body); http.body_size must be 0 for a stream.
func (st *Stream) onResult(r *brokerv1.ExecResult) error {
	st.mu.Lock()
	if st.result != nil {
		st.mu.Unlock()
		st.fail(ErrStreamCut)
		return errStream("a second result")
	}
	st.result = r
	bad := r.GetStream() && (r.GetHttp().GetBodySize() != 0 || r.GetMail().GetBodySize() != 0 || len(r.GetReceipt()) > 0)
	st.mu.Unlock()
	if !r.GetStream() {
		st.s.streams.remove(st)
		st.giveMemory()
	}
	select {
	case st.head <- r:
	default:
	}
	st.notify()
	if bad {
		st.fail(ErrStreamCut)
		return errStream("a stream result with a body size or a receipt")
	}
	return nil
}

// onBody takes one body chunk: in order, at most ChunkSize, within the credit, never after the last.
func (st *Stream) onBody(b *brokerv1.ExecBody) error {
	st.mu.Lock()
	var bad string
	switch {
	case st.result == nil || !st.result.GetStream():
		bad = "a body chunk before a stream result"
	case st.last || st.trailer != nil:
		bad = "a body chunk after the last"
	case b.GetSeq() != st.seq:
		bad = "a body chunk out of order"
	case len(b.GetData()) > ChunkSize:
		bad = "a body chunk over the chunk size"
	case !st.cr.receive(len(b.GetData())):
		bad = "a body chunk beyond the credit"
	}
	if bad != "" {
		st.mu.Unlock()
		st.fail(ErrStreamCut)
		return errStream(bad)
	}
	st.seq++
	st.last = b.GetLast()
	if d := b.GetData(); len(d) > 0 && st.err == nil && !st.closed {
		st.sum.Write(d)
		st.buf = append(st.buf, d)
	} else if len(d) > 0 {
		st.sum.Write(d)
	}
	st.mu.Unlock()
	st.notify()
	return nil
}

// onTrailer takes the stream's trailer: an OK trailer after the last chunk, or directly after the result for an empty
// body; a REFUSED or FAILED trailer at any point, since the broker ends a body it refuses or fails mid-way (a cap
// overrun, secret_in_file, a stall, an upstream error, a cancel) with the trailer and no last chunk. Either way its
// body_size and body_sha256 must be what arrived.
func (st *Stream) onTrailer(t *brokerv1.ExecTrailer) error {
	st.mu.Lock()
	var bad string
	switch {
	case st.result == nil || !st.result.GetStream():
		bad = "a trailer without a stream result"
	case st.trailer != nil:
		bad = "a second trailer"
	case !st.last && st.cr.received > 0 && t.GetStatus() == brokerv1.ExecResult_OK:
		bad = "an OK trailer before the last chunk"
	case t.GetBodySize() != st.cr.received:
		bad = "a trailer whose body size differs from the body"
	case !bytes.Equal(t.GetBodySha256(), st.sum.Sum(nil)):
		bad = "a trailer whose digest differs from the body"
	}
	if bad != "" {
		st.mu.Unlock()
		st.fail(ErrStreamCut)
		st.s.streams.remove(st)
		return errStream(bad)
	}
	st.trailer = t
	read := len(st.buf) == 0
	st.mu.Unlock()
	st.s.streams.remove(st)
	if read {
		st.giveMemory()
	}
	st.notify()
	return nil
}

// onTrailer hands a trailer to its stream; a trailer for an unknown or finished stream is dropped (a late or
// cancelled execution).
func (s *session) onTrailer(t *brokerv1.ExecTrailer) error {
	if st := s.streams.get(t.GetExecId()); st != nil {
		return st.onTrailer(t)
	}
	return nil
}
