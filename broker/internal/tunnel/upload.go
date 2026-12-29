package tunnel

// Upload steps (docs/design/25-files.md#grant-and-broker).
//
// An ExecRequest whose grant says xfer upload is dispatched at once, before its body: the executor runs steps 1–9
// and then reads the body as it forwards it to the service, never holding it whole. The body arrives in ExecBody
// frames under request-side credit: each upload starts with an implicit window of InitialWindow bytes, and the
// broker extends it with BrokerFrame.upload_credit as the executor consumes bytes, so at most InitialWindow plus
// UploadCreditStep bytes of one upload wait in memory. A gateway that sends beyond its credit, out of order, more
// than the declared size, or a last flag before the end, breaks the upload: the executor's reader fails and the
// step ends with upload_mismatch before the service receives a complete request. So does Cancel, a session end, or
// no body frame for CreditIdle.

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
)

// UploadCreditStep is the smallest credit the broker sends back for an upload.
const UploadCreditStep = 256 << 10

// UploadExecutor is implemented by an Executor that runs upload steps (*verify.Executor).
type UploadExecutor interface {
	ExecUpload(ctx context.Context, req *brokerv1.ExecRequest, body io.Reader) verify.Result
}

var errUploadBroken = errors.New("tunnel: upload body broken")

// uploadBody is one upload's body as it arrives: an io.Reader for the executor, fed by the session's frame loop.
type uploadBody struct {
	s    *session
	id   string
	size uint64

	mu       sync.Mutex
	wake     chan struct{} // signalled when data, the end or an error arrives
	chunks   [][]byte
	recv     uint64 // bytes received
	seq      uint32
	allowed  uint64 // InitialWindow plus the credit sent
	pending  uint64 // consumed bytes not yet credited back
	last     bool
	err      error
	consumer bool // false once the executor no longer reads (refused, or finished)
}

func newUploadBody(s *session, id string, size uint64) *uploadBody {
	return &uploadBody{s: s, id: id, size: size, wake: make(chan struct{}, 1), allowed: InitialWindow, consumer: true}
}

func (u *uploadBody) signal() {
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

// fail breaks the upload; the executor's next Read returns the error.
func (u *uploadBody) fail(err error) {
	u.mu.Lock()
	if u.err == nil {
		u.err = err
	}
	u.chunks = nil
	u.mu.Unlock()
	u.signal()
}

// push takes one ExecBody frame.
func (u *uploadBody) push(b *brokerv1.ExecBody) {
	u.mu.Lock()
	n := uint64(len(b.GetData()))
	bad := u.err != nil || u.last || b.GetSeq() != u.seq || len(b.GetData()) > ChunkSize || u.recv+n > u.size ||
		u.recv+n > u.allowed || (b.GetLast() != (u.recv+n == u.size))
	if bad {
		u.mu.Unlock()
		u.fail(errUploadBroken)
		return
	}
	u.seq++
	u.recv += n
	u.last = b.GetLast()
	if n > 0 {
		u.chunks = append(u.chunks, b.GetData())
	}
	u.mu.Unlock()
	u.signal()
}

// Read implements io.Reader for the executor.
func (u *uploadBody) Read(p []byte) (int, error) {
	idle := time.NewTimer(limits.creditIdle)
	defer idle.Stop()
	for {
		u.mu.Lock()
		switch {
		case u.err != nil:
			err := u.err
			u.mu.Unlock()
			return 0, err
		case len(u.chunks) > 0:
			n := copy(p, u.chunks[0])
			if n == len(u.chunks[0]) {
				u.chunks = u.chunks[1:]
			} else {
				u.chunks[0] = u.chunks[0][n:]
			}
			u.pending += uint64(n) //nolint:gosec // G115: n ≥ 0
			var credit uint64
			if u.pending >= UploadCreditStep && u.allowed < u.size {
				credit, u.pending = u.pending, 0
				u.allowed += credit
			}
			u.mu.Unlock()
			if credit > 0 {
				u.s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_UploadCredit{UploadCredit: &brokerv1.BodyCredit{
					ExecId: u.id, Bytes: credit}}})
			}
			return n, nil
		case u.last:
			u.mu.Unlock()
			return 0, io.EOF
		}
		u.mu.Unlock()
		select {
		case <-u.wake:
		case <-idle.C:
			u.fail(errUploadBroken) // no body for CreditIdle: stalled
		case <-u.s.done:
			u.fail(errUploadBroken)
		}
	}
}

// isUpload reports whether req's grant is an upload step (parsed, not verified: the executor verifies it).
func isUpload(req *brokerv1.ExecRequest) bool {
	x, err := grant.SignedXfer(req.GetGrant())
	return err == nil && x == grant.XferUpload && (req.GetHttp() != nil || req.GetMail() != nil)
}

// startUpload dispatches an upload step at once and registers its body for the frames that follow. It is called
// with s.mu held and releases it.
func (s *session) startUpload(ctx context.Context, req *brokerv1.ExecRequest) {
	id := req.GetExecId()
	ue, ok := s.cl.c.Exec.(UploadExecutor)
	if !ok {
		s.mu.Unlock()
		s.refuse(id, grant.RefusalXferMismatch)
		return
	}
	u := newUploadBody(s, id, req.GetHttp().GetBodySize()+req.GetMail().GetBodySize()) // a oneof: one is set
	if s.uploads == nil {
		s.uploads = map[string]*uploadBody{}
	}
	s.uploads[id] = u
	s.running[id] = true
	s.cl.running.Add(1)
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.cl.running.Add(-1)
		res := ue.ExecUpload(ctx, req, u)
		u.mu.Lock()
		u.consumer = false
		u.mu.Unlock()
		s.mu.Lock()
		delete(s.uploads, id)
		s.mu.Unlock()
		s.sendResult(id, resultFrames(id, res, s.mcpBody.Load(), s.maxResponse.Load()))
		s.mu.Lock()
		delete(s.running, id)
		delete(s.cancelled, id)
		s.mu.Unlock()
	}()
}

// uploadFrame routes an ExecBody to its upload; false when id is no upload of this session.
func (s *session) uploadFrame(b *brokerv1.ExecBody) bool {
	s.mu.Lock()
	u := s.uploads[b.GetExecId()]
	s.mu.Unlock()
	if u == nil {
		return false
	}
	u.push(b)
	return true
}

// cancelUpload breaks an upload's body (Cancel); false when id is no upload of this session.
func (s *session) cancelUpload(id string) bool {
	s.mu.Lock()
	u := s.uploads[id]
	s.mu.Unlock()
	if u == nil {
		return false
	}
	u.fail(errUploadBroken)
	return true
}
