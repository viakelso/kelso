package tunnelhub

import (
	"context"
	"errors"
	"io"
	"maps"
	"sync"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Upload steps (UP; docs/design/25-files.md, Grant and broker). The request body of an upload is streamed from a
// reader in ExecBody frames of at most ChunkSize under request-side credit: each upload starts with an implicit
// window of InitialWindow bytes and the broker extends it with BrokerFrame.upload_credit as the service takes the
// bytes, so the gateway never sends more than the broker can hold. The response is an ordinary ExecResult with its
// body. A reader that fails (a stage whose bytes no longer match its facts) stops the body short: the broker never
// receives a complete body, holds back the end and answers FAILED upload_mismatch.

// uploadCredit is the request-side credit of one upload.
type uploadCredit struct {
	mu      sync.Mutex
	allowed uint64
	wake    chan struct{}
}

func (c *uploadCredit) add(n uint64) {
	c.mu.Lock()
	c.allowed += n
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// ExecuteUpload sends one upload step: req.Exec announces body_size, and body supplies exactly that many bytes.
func (h *Hub) ExecuteUpload(ctx context.Context, req core.ExecRequest, body io.Reader) (core.ExecResult, error) {
	if req.Exec == nil || req.Exec.GetExecId() == "" || (req.Exec.GetHttp() == nil && req.Exec.GetMail() == nil) ||
		body == nil {
		return core.ExecResult{}, kelso.New(problem.Internal, "")
	}
	s, err := h.session(req.Workspace, req.Broker)
	if err != nil {
		return core.ExecResult{}, err
	}
	if err := filePeer(req.Exec.GetGrant(), s.hello.GetFileProtocol()); err != nil {
		return core.ExecResult{}, err
	}
	if s.hello.GetFileProtocol() < grant.UploadProtocol {
		return core.ExecResult{}, kelso.New(problem.BrokerUpgradeNeeded, "the broker runs no uploads")
	}
	res, err := s.executeUpload(ctx, req, body)
	if err == nil {
		res.Manifests = maps.Clone(s.manifests)
	}
	return res, err
}

func (s *session) executeUpload(ctx context.Context, req core.ExecRequest, body io.Reader) (core.ExecResult, error) {
	if err := s.h.responses.admit(s.wsp, 0); err != nil {
		return core.ExecResult{}, err
	}
	id := req.Exec.GetExecId()
	size := req.Exec.GetHttp().GetBodySize()
	if m := req.Exec.GetMail(); m != nil { // a mail upload (32 Attachments): the message streams as the body
		size = m.GetBodySize()
	}
	p := &pending{out: make(chan core.ExecResult, 1)}
	cr := &uploadCredit{allowed: InitialWindow, wake: make(chan struct{}, 1)}
	s.mu.Lock()
	if _, dup := s.execs[id]; dup {
		s.mu.Unlock()
		return core.ExecResult{}, kelso.New(problem.Internal, "")
	}
	if n := s.hello.GetMaxInflight(); n > 0 && len(s.execs) >= int(min(n, maxInflightCap)) {
		s.mu.Unlock()
		return core.ExecResult{}, inflightLimited()
	}
	s.execs[id] = p
	if s.uploads == nil {
		s.uploads = map[string]*uploadCredit{}
	}
	s.uploads[id] = cr
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.execs, id)
		delete(s.uploads, id)
		s.release(p)
		s.mu.Unlock()
	}()
	if err := s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: req.Exec}}); err != nil {
		if errors.Is(err, errClosed) {
			return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "the broker disconnected")
		}
		return core.ExecResult{}, err
	}
	// From here the broker may act on the request: a drop is an unknown outcome.
	sendErr := s.sendUpload(ctx, id, size, body, cr, p)
	if sendErr != nil && !errors.Is(sendErr, errBodyEnded) {
		// The body stopped short (the stage failed its check, ctx ended, the session closed): cancel, so the
		// broker cuts the upstream request, and answer at once without waiting for its verdict; the broker drops
		// the result of a cancelled execution, and one that still arrives finds nobody waiting.
		cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		cancel()
		_ = s.enqueue(cctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Cancel{Cancel: &brokerv1.Cancel{ExecId: id}}})
		if errors.Is(sendErr, errClosed) {
			return unknownOutcome(id), nil
		}
		if ctx.Err() != nil {
			return core.ExecResult{}, ctx.Err()
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: id, Status: brokerv1.ExecResult_FAILED,
			Refusal: grant.RefusalUploadMismatch}}, nil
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
		cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		cancel()
		_ = s.enqueue(cctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Cancel{Cancel: &brokerv1.Cancel{ExecId: id}}})
		return core.ExecResult{}, ctx.Err()
	}
}

// errBodyEnded: the broker answered before the whole body went (a refusal before the body was read).
var errBodyEnded = errors.New("tunnelhub: the broker answered during the upload")

// errUploadShort: the reader ended before or after body_size.
var errUploadShort = errors.New("tunnelhub: upload body does not match its announced size")

// sendUpload sends body in frames within the credit. A result arriving first ends the send (errBodyEnded).
func (s *session) sendUpload(ctx context.Context, id string, size uint64, body io.Reader, cr *uploadCredit, p *pending) error {
	buf := make([]byte, ChunkSize)
	var sent uint64
	for seq := uint32(0); ; seq++ {
		want := min(uint64(ChunkSize), size-sent)
		n, err := io.ReadFull(body, buf[:want])
		if err != nil && (want > 0 || !errors.Is(err, io.EOF)) {
			if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
				return errUploadShort
			}
			return err
		}
		got := uint64(n) //nolint:gosec // G115: 0 ≤ n ≤ ChunkSize (io.ReadFull)
		last := sent+got == size
		if last {
			// The reader must end exactly here: a reader with more bytes is not the body the grant names, and a
			// reader that verifies itself at its end (a stage) reports a mismatch only then.
			var one [1]byte
			if m, err := body.Read(one[:]); m > 0 || err == nil {
				return errUploadShort
			} else if !errors.Is(err, io.EOF) {
				return err
			}
		}
		for {
			cr.mu.Lock()
			ok := sent+got <= cr.allowed
			cr.mu.Unlock()
			if ok {
				break
			}
			select {
			case <-cr.wake:
			case r := <-p.out:
				deliver(p, r) // put it back for the caller
				return errBodyEnded
			case <-s.done:
				return errClosed
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		f := &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Body{Body: &brokerv1.ExecBody{ExecId: id, Seq: seq,
			Data: append([]byte(nil), buf[:n]...), Last: last}}}
		if err := s.enqueue(ctx, f); err != nil {
			return err
		}
		sent += got
		if last {
			return nil
		}
	}
}

// onUploadCredit extends an upload's request-side credit. Credit for an unknown or finished upload is ignored.
func (s *session) onUploadCredit(c *brokerv1.BodyCredit) error {
	s.mu.Lock()
	cr := s.uploads[c.GetExecId()]
	s.mu.Unlock()
	if cr == nil {
		return nil
	}
	if c.GetBytes() == 0 || c.GetBytes() > core.StageMaxBytes+grant.MaxUploadFrame*4 {
		return errors.New("tunnelhub: upload credit out of range")
	}
	cr.add(c.GetBytes())
	return nil
}
