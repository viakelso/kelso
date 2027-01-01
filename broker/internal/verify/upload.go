package verify

// Upload steps (docs/design/25-files.md#grant-and-broker).
//
// An upload step is an http action with xfer upload on the upload: true route of a transfer: upload op. Its body
// is prefix ‖ file ‖ suffix (with further files, each after its own gap: up.more) and arrives from the tunnel as a stream (ExecUpload), never assembled: the tunnel feeds
// it under request-side credit. Steps 1–9 run before a byte is read; step 7 checks the request hash against the
// grant's upload digest (the stage's SHA-256 and size, the prefix's and the suffix's digests and sizes) instead of
// SHA-256(body). Steps 10 and 11 run in the UploadOutbound with the streamed body: on the fence, or as the first
// and only hop on the route's file host (the credential only where the per-hop rule allows it), never following a
// redirect.
//
// A file part with an encoding (up.enc) is encoded as it passes (grant.EncodeBody), after the verification: the
// digests are of the bytes the gateway streams, and the service gets psz + encoded + ssz bytes.
//
// The broker verifies the body while it forwards it: an uploadReader hashes every piece as it passes and holds back
// the last chunk until the sizes and all the digests equal the grant's. On a mismatch, or a cut before the
// end (tunnel, cancel, stall), its Read fails, the transport resets the upstream request before its last bytes, and
// the step ends FAILED with upload_mismatch: the service never receives a complete request.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// UploadHold is how many bytes at the end of an upload body the broker holds back until the body is verified.
const UploadHold = 64 << 10

// UploadCall is an upload step that passed steps 1–9. Call.Body is nil: the body is Body, of ContentLength bytes.
type UploadCall struct {
	Call
	// FileHost is the route's file host when the step goes to one (step 8 matched it); nil on the fence.
	FileHost *manifest.FileHost
	// SendPath is the presigned path exactly as given (netguard.Target.SendPath), or empty.
	SendPath string
	// Body is the verified body: its Read fails on a mismatch or a cut, before the last bytes.
	Body io.Reader
	// ContentLength is the body's size, sent as Content-Length.
	ContentLength int64
}

// UploadOutbound performs steps 10 and 11 for an upload step. Response.Hosts-like placement is the first hop only;
// it follows no redirect and doesn't refresh a credential and retry.
type UploadOutbound interface {
	Upload(ctx context.Context, c UploadCall) (*Response, error)
}

// errUploadMismatch is the uploadReader's failure: the body differs from the grant or was cut.
var errUploadMismatch = errors.New("upload body does not match the grant")

// uploadReader verifies an upload body against its spec while it is read (see the package comment above): every
// piece (the prefix, each file and each gap before a further file, the suffix) is hashed as it passes.
type uploadReader struct {
	src     io.Reader
	segs    []grant.UploadSegment
	ends    []uint64 // body offset where each piece ends
	hs      []hash.Hash
	total   uint64
	release uint64 // bytes before this offset pass at once; the rest waits for the verification
	pos     uint64 // bytes read from src
	held    []byte
	out     int // bytes of held already returned

	mu       sync.Mutex
	failed   bool
	verified bool
}

func newUploadReader(src io.Reader, up grant.Upload) *uploadReader {
	segs := up.Segments()
	r := &uploadReader{src: src, segs: segs, ends: make([]uint64, len(segs)), hs: make([]hash.Hash, len(segs))}
	for i, sg := range segs {
		r.total += sg.Size
		r.ends[i], r.hs[i] = r.total, sha256.New()
	}
	r.release = r.total - min(r.total, UploadHold)
	return r
}

// feed hashes b, which starts at body offset at, into the pieces it belongs to.
func (r *uploadReader) feed(at uint64, b []byte) {
	i := 0
	for len(b) > 0 {
		for i < len(r.ends)-1 && r.ends[i] <= at {
			i++
		}
		n := min(uint64(len(b)), r.ends[i]-at)
		if n == 0 { // bytes past the end: the size check fails them
			return
		}
		r.hs[i].Write(b[:n])
		b, at = b[n:], at+n
	}
}

// match reports whether every piece hashed to the spec's digest.
func (r *uploadReader) match() bool {
	for i, sg := range r.segs {
		if !bytes.Equal(r.hs[i].Sum(nil), sg.Hash) {
			return false
		}
	}
	return true
}

func (r *uploadReader) fail() error {
	r.mu.Lock()
	r.failed = true
	r.mu.Unlock()
	return errUploadMismatch
}

// Read implements io.Reader for the outbound's request body.
func (r *uploadReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	failed, verified := r.failed, r.verified
	r.mu.Unlock()
	switch {
	case failed:
		return 0, errUploadMismatch
	case verified:
		if r.out >= len(r.held) {
			return 0, io.EOF
		}
		n := copy(p, r.held[r.out:])
		r.out += n
		return n, nil
	case len(p) == 0:
		return 0, nil
	}
	if r.pos < r.release {
		n, err := r.src.Read(p[:min(uint64(len(p)), r.release-r.pos)])
		r.feed(r.pos, p[:n])
		r.pos += uint64(n) //nolint:gosec // G115: n ≥ 0
		if err != nil && (r.pos < r.total || !errors.Is(err, io.EOF)) {
			if n > 0 {
				return n, nil // the error comes back on the next Read
			}
			return 0, r.fail()
		}
		return n, nil
	}
	// The held part: read it whole, check that nothing follows, verify, then release it.
	for r.pos < r.total {
		buf := make([]byte, min(r.total-r.pos, 32<<10))
		n, err := r.src.Read(buf)
		r.feed(r.pos, buf[:n])
		r.held = append(r.held, buf[:n]...)
		r.pos += uint64(n) //nolint:gosec // G115: n ≥ 0
		if err != nil && r.pos < r.total {
			return 0, r.fail()
		}
	}
	var one [1]byte
	if n, err := r.src.Read(one[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return 0, r.fail() // more bytes than the grant says, or a failure at the end
	}
	if !r.match() {
		return 0, r.fail()
	}
	r.mu.Lock()
	r.verified = true
	r.mu.Unlock()
	return r.Read(p)
}

// state reports whether the body failed verification and whether it was verified (its last bytes released).
func (r *uploadReader) state() (failed, verified bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failed, r.verified
}

// ExecUpload verifies and runs one upload step whose body arrives as a stream (the tunnel feeds body under
// request-side credit, never assembled). A request whose grant is not an upload step is refused at step 7, as Exec
// refuses an upload grant with an assembled body.
func (e *Executor) ExecUpload(ctx context.Context, req *brokerv1.ExecRequest, body io.Reader) Result {
	t0 := e.c.Now()
	if req == nil {
		req = &brokerv1.ExecRequest{}
	}
	ck, ref := e.check(ctx, req, nil)
	if ref == nil && !grant.IsUpload(ck.g) {
		ref = refusedCode(7, grant.RefusalRequestMismatch)
	}
	defer func() {
		if ck != nil && ck.release != nil {
			ck.release()
		}
	}()
	if ref != nil {
		res := Result{Frame: &brokerv1.ExecResult{ExecId: req.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: ref.code, RetryAfterMs: retryAfterMs(ref.wait)}}
		e.logRateLimited(ck, ref)
		if ck != nil {
			e.logRefusal(ctx, res.Frame, ck, ref, t0)
		}
		return res
	}
	return e.executeUpload(ctx, req, ck, body, t0)
}

// matchUpload is step 7 for an upload step: the declared body size is the spec's and the request hash covers the
// upload digest. Called by matchAction for a grant with xfer upload.
func matchUpload(hr *brokerv1.HttpRequest, h http.Header, body []byte, g grant.Grant) bool {
	if body != nil || g.Act.Up == nil || hr.GetBodySize() != g.Act.Up.BodySize() {
		return false
	}
	rh, err := grant.UploadRequestHash(hr.GetMethod(), hr.GetUrl(), h, *g.Act.Up)
	return err == nil && grant.EqualHash(rh, g.Act.RH)
}

// executeUpload runs an upload step that passed steps 1–9, then steps 12 and 13 with a receipt v3.
func (e *Executor) executeUpload(ctx context.Context, req *brokerv1.ExecRequest, ck *checked, body io.Reader, t0 time.Time) Result {
	if ck.g.Act.K == grant.ActionMail {
		return e.executeMailUpload(ctx, req, ck, body, t0) // 32 Attachments (mail_files.go)
	}
	hr := req.GetHttp()
	frame := &brokerv1.ExecResult{ExecId: req.GetExecId()}
	var first = ck.file.target
	hosts := []string{receipts.Host(first)}
	uo, ok := e.c.Outbound.(UploadOutbound)
	if !ok {
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts})
		return Result{Frame: frame}
	}
	url, _ := grant.NormalizeURL(hr.GetUrl())
	sctx, stop := context.WithTimeout(ctx, MaxFileDuration)
	defer stop()
	ur := newUploadReader(body, *ck.g.Act.Up)
	maxb := e.MaxResponse()
	if l := ck.m.Manifest.Limits; l != nil && l.MaxResponseBytes > 0 {
		maxb = min(maxb, l.MaxResponseBytes)
	}
	resp, err := uo.Upload(sctx, UploadCall{Call: Call{RateGroup: ck.group, Grant: ck.g, Record: ck.rec, Manifest: ck.m, Route: ck.route,
		Slot: ck.slot, Method: hr.GetMethod(), URL: url, Header: ck.header.Clone(), Write: true, MaxResponseBytes: maxb},
		FileHost: ck.file.host, SendPath: first.SendPath, Body: grant.EncodeBody(ur, *ck.g.Act.Up),
		ContentLength: int64(ck.g.Act.Up.SentSize())}) //nolint:gosec // G115: ≤ 4/3 × 100 MiB + 128 KiB
	failed, verified := ur.state()
	if resp != nil {
		defer func() {
			for _, s := range resp.Injected {
				clear(s)
			}
		}()
	}
	acct := ck.rec.Account
	if resp != nil && resp.Account != "" {
		acct = resp.Account
	}
	switch {
	case failed:
		// The body differed from the grant or was cut: the request was reset before its end.
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUploadMismatch
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts, acct: acct})
		return Result{Frame: frame}
	case err != nil:
		uploadFailure(frame, err, verified)
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts, acct: acct})
		return Result{Frame: frame}
	}
	status := uint(max(resp.Status, 0))
	after := func(code string) Result {
		frame.Status, frame.Refusal = brokerv1.ExecResult_UNKNOWN_OUTCOME, code
		e.signFile(ctx, frame, ck, t0, fileSigned{status: status, hosts: hosts, acct: acct})
		return Result{Frame: frame}
	}
	if resp.Truncated || int64(len(resp.Body)) > maxb {
		return after(grant.RefusalResponseTooLarge)
	}
	rbody, code := decodeBody(resp.Header, resp.Body, maxb, ck.m.Manifest.Limits != nil && ck.m.Manifest.Limits.Decompress)
	if code != "" {
		return after(code)
	}
	h := resp.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	for _, k := range droppedResponseHeaders {
		h.Del(k)
	}
	h.Del("Content-Encoding")
	h.Del("Transfer-Encoding")
	h.Del("Content-Length")
	h.Del("Location") // an upload URL's redirect target may be a bearer link
	h, out, scrub := e.c.Scanner.Scan(resp.Injected, h, rbody)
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
	sum := sha256.Sum256(out)
	e.signFile(ctx, frame, ck, t0, fileSigned{status: status, sum: sum[:], scrub: max(scrub, 0), hosts: hosts, acct: acct})
	return Result{Frame: frame, Body: out}
}

// uploadFailure is the result of an upload whose request failed with err: a refusal when nothing was sent and the code says why
// (fileFailure). Verified says that the whole body left, so that the service may have stored the file.
func uploadFailure(frame *brokerv1.ExecResult, err error, verified bool) {
	var oe *OutboundError
	code, sent := grant.RefusalUpstreamError, true
	if errors.As(err, &oe) {
		code, sent = oe.Code, oe.Sent
	}
	status, why := fileFailure(code, sent)
	switch {
	case !sent && status == brokerv1.ExecResult_REFUSED:
		frame.Status, frame.Refusal, frame.RefusalDetail = status, why, oe.refusalDetail()
	case sent && verified:
		frame.Status, frame.Refusal = brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError
	default:
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
	}
}
