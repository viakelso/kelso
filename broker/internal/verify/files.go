package verify

// File steps (docs/design/25-files.md#the-transfer-through-the-broker).
//
// A file step is an http action whose grant carries the xfer marker: the file: true route of a transfer: download
// op. It runs the same verification order as any request, with these additions:
//
//   - step 6: the ceiling allows files, lim.maxb is within the effective file cap and lim.redir within the
//     manifest's max_hops (ceiling.CheckFiles); then a streaming slot under the sub-limits (ceiling.AcquireStream),
//     taken before the connection's concurrency slot and held until the stream ends;
//   - step 8: xfer exactly on file: true routes of transfer: download ops, of the op's own kind, with lim.maxb
//     (xfer_mismatch); a route with host is matched on that file host (manifest.Bound.MatchFileOp);
//   - steps 10 and 11: the FileOutbound places the first hop on the fence or the route's file host, follows
//     redirects itself to declared hosts, and injects the credential per hop (outbound/download.go);
//   - step 12: the body streams through the cap (lim.maxb, or the encoded cap for json_base64) and the streaming
//     leak scan; a hit fails the download with secret_in_file;
//   - step 13: a receipt v3 with the host of every hop, signed when the stream ends and sent in the ExecTrailer.
//
// The answer is an ExecResult with stream set and the allowlisted response headers, then the body in chunks
// within the gateway's credit (tunnel/stream.go), then one ExecTrailer. Failures before the final response (a
// refused redirect, an address blocked) answer an ordinary ExecResult with a receipt v3 and no stream.
//
// File secrets (signed URLs, and the path and query of every hop after the first) never appear in a log, error,
// receipt or metric: the outbound's errors carry no URL, and receipts carry only hosts.

import (
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// fileProtocol is the file protocol this broker speaks (Hello.file_protocol): xfer grants, ExecResult.stream,
// ExecTrailer, BodyCredit and receipt v3.
var fileProtocol uint32 = grant.MailFilesProtocol

// FileProtocol returns the broker's Hello.file_protocol.
func FileProtocol() uint32 { return fileProtocol }

// fileRoute is step 8's check of a matched typed route against the grant's xfer marker (25 Grant and
// verification): a file: true route runs only as a file step (a grant with xfer and lim.maxb), and xfer only on a
// file route (xfer_mismatch). A file route on a connection whose ceiling has no files tier is ceiling_denied, and
// a broker that doesn't stream (fileProtocol 0, as in tests) runs no file route at all. So a plain read grant can never reach
// a file route, whose path space ({name+}) may cover the service's whole API.
func fileRoute(g grant.Grant, rt manifest.Route, c brokerlocal.Ceiling) *refusal {
	if g.Act.Xfer == grant.XferUpload || rt.Upload {
		return uploadRoute(g, rt, c) // upload_route.go
	}
	if err := grant.CheckXfer(g, rt.File); err != nil {
		return refused(8, err)
	}
	if !rt.File {
		return nil
	}
	if !brokerlocal.FilesAllowRead(c) {
		return refusedCode(8, grant.RefusalCeilingDenied)
	}
	if fileProtocol < grant.FileProtocol {
		return refusedCode(8, grant.RefusalXferMismatch)
	}
	return nil
}

// rawOnFileRoute is step 8's check of a raw.http request against the manifest's download routes: a
// request that a download op's file route matches is refused (xfer_mismatch), so raw: read can't fetch files around
// the files ceiling, its cap, its leak scan and receipt v3. Only a typed file step reaches a file route.
func rawOnFileRoute(bound *manifest.Bound, m *manifest.Manifest, method string, t netguard.Target, on manifest.Class) *refusal {
	// The path may have a "/" too many for its route (manifest.Class.Near).
	if slices.ContainsFunc(on.Matches, func(mt manifest.RouteMatch) bool { return manifest.IsDownload(mt.Op) }) {
		return refusedCode(8, grant.RefusalXferMismatch)
	}
	for _, op := range m.Ops {
		if up, ok := manifest.UploadRoute(op); ok && up.Host == "" { // raw never reaches an upload route
			if mt, err := bound.MatchOp(manifest.OpRef(op), method, t); err == nil && mt.Route.Upload {
				return refusedCode(8, grant.RefusalXferMismatch)
			}
		}
		if !manifest.IsDownload(op) {
			continue
		}
		if _, err := bound.MatchOp(manifest.OpRef(op), method, t); err == nil {
			return refusedCode(8, grant.RefusalXferMismatch)
		}
	}
	return nil
}

// noFileStep is step 8's check for a request that matches no typed route (raw.http, raw.graphql, an MCP call): a
// grant with the xfer marker is refused as xfer_mismatch, so a raw grant can't run as a streamed file step once the
// broker speaks the file protocol (25 Grant and verification).
func noFileStep(g grant.Grant) *refusal {
	if err := grant.CheckXfer(g, false); err != nil {
		return refused(8, err)
	}
	return nil
}

// File step limits (25 Streaming).
const (
	// FileChunk is the largest body chunk a stream returns (one ExecBody frame).
	FileChunk = 64 << 10
	// MaxFileDuration bounds a whole file step, first hop to last byte.
	MaxFileDuration = 10 * time.Minute
)

// FileResponseHeaders are the only final-hop response headers a file step returns; Location, Content-Location,
// Link and x-amz-* never leave the broker.
var FileResponseHeaders = []string{"Content-Type", "Content-Length", "Content-Disposition", "Etag", "Last-Modified"}

// FileCall is a file step that passed steps 1–9. Call.URL is the first hop; Call.Redirects is lim.redir;
// Call.MaxResponseBytes is unused (the stream caps the body).
type FileCall struct {
	Call
	// Xfer is the grant's xfer marker.
	Xfer string
	// FileHost is the route's file host when its first hop is on one (step 8 matched it); nil for a route on the
	// fence.
	FileHost *manifest.FileHost
	// SendPath is the first hop's presigned path exactly as given, when it is spelled other than canonically
	// (netguard.Target.SendPath); step 8 matched the canonical spelling on a query: signed file route. Only the
	// request line uses it; empty for every other step.
	SendPath string
}

// FileResponse is the final hop's answer, or what the step got to before it failed.
type FileResponse struct {
	Status int
	Header http.Header   // the final hop's headers (the executor keeps only FileResponseHeaders)
	Body   io.ReadCloser // decoded (gzip within the ratio cap), not capped; nil when the step failed
	// Hosts is the host of every hop sent or refused, in order (receipts.Host), for the receipt.
	Hosts []string
	// Injected lists every secret injected on any hop; the executor scans the body for them and clears them.
	Injected [][]byte
	// Scrub counts injected secrets found in a Location.
	Scrub   int
	Account string
}

// FileOutbound performs steps 10 and 11 for a file step: placement of every hop, redirects, the per-hop credential
// rule. On failure it returns an *OutboundError and, where it got that far, a FileResponse with Hosts, Injected and
// Scrub (Body nil).
type FileOutbound interface {
	Download(ctx context.Context, c FileCall) (*FileResponse, error)
}

// fileStep is what steps 6 and 8 established for a file step.
type fileStep struct {
	host    *manifest.FileHost
	release func() // the streaming slot
	// target is the first hop step 8 matched: canonical, with SendPath set when the URL is a presigned path in a
	// spelling of its own (netguard.ParseSignedURL). Only a query: signed route on a file host takes such a path.
	target netguard.Target
}

// signed reports whether step 8 took the first hop's path in a presigned spelling of its own.
func (f *fileStep) signed() bool { return f != nil && f.target.SendPath != "" }

// signedFileTarget is step 8's second chance for a file step's URL that ParseURL refuses only for its path
// spelling: a presigned path (an S3 SigV4 key escaping "+", "=", "$", "&", ":" or "@") is signed over its exact
// bytes. It returns the canonical target for matching; matchOpRoute then requires a query: signed file route.
func signedFileTarget(raw string, ck *checked) (netguard.Target, error) {
	if ck.file == nil { // only a file step (step 6 ran checkFiles)
		return netguard.Target{}, errNotSigned
	}
	return netguard.ParseSignedURL(raw)
}

var errNotSigned = errors.New("not a file step")

// fileWait bounds the wait for a streaming slot at step 6: the grant's lim.tmo, as for the first byte.
func fileWait(g grant.Grant) time.Duration {
	if g.Lim != nil && g.Lim.Tmo != nil {
		return time.Duration(min(*g.Lim.Tmo, grant.MaxTimeoutMillis)) * time.Millisecond
	}
	return DefaultTimeout
}

// checkFiles is step 6 for a file step. It holds a streaming slot in ck.release (released with the concurrency
// slot, withFileRelease).
func (e *Executor) checkFiles(ctx context.Context, ck *checked) *refusal {
	g := ck.g
	if g.Act.Xfer == "" {
		return nil
	}
	// Raw and MCP calls are never file steps: step 8 refuses their xfer (noFileStep, xfer_mismatch), not the files
	// ceiling here.
	if (g.Act.K != grant.ActionHTTP && g.Act.K != grant.ActionMail) || g.Act.Op == ceiling.OpRawHTTP ||
		g.Act.Op == ceiling.OpRawGraphQL {
		return nil
	}
	var m *manifest.Manifest
	if ck.m != nil {
		m = &ck.m.Manifest
	}
	if err := ceiling.CheckFiles(ck.rec, m, g); err != nil {
		return refused(6, err)
	}
	wctx, cancel := context.WithTimeout(ctx, fileWait(g))
	defer cancel()
	release, err := e.c.Limiter.AcquireStream(wctx, ck.rec.ID, g.Chain.Root, ck.rec.Ceiling.Rate.Concurrency)
	if err != nil {
		return refused(6, err)
	}
	ck.file = &fileStep{release: release}
	ck.release = release
	return nil
}

// withFileRelease joins the concurrency slot's release with a file step's streaming slot.
func (ck *checked) withFileRelease(release func()) func() {
	if ck.file == nil || ck.file.release == nil {
		return release
	}
	stream := ck.file.release
	return func() { release(); stream() }
}

// matchOpRoute is step 8's route match for a typed op: the route on the fence (MatchOp), or a download op's file
// route that names a file host (MatchFileOp); then xfer must be on exactly the file routes of download ops, of the
// op's own kind, with lim.maxb.
func (e *Executor) matchOpRoute(bound *manifest.Bound, method string, t netguard.Target, ck *checked) (manifest.RouteMatch, *refusal) {
	bad := refusedCode(8, grant.RefusalRouteMismatch)
	g := ck.g
	var host *manifest.FileHost
	match, err := bound.MatchOp(g.Act.Op, method, t)
	if err != nil {
		m, h, ferr := bound.MatchFileOp(g.Act.Op, method, t)
		if ferr != nil {
			return manifest.RouteMatch{}, bad
		}
		match, host = m, &h
	}
	if match.Slot != ck.slot {
		return manifest.RouteMatch{}, bad
	}
	isFile := match.Route.File && manifest.IsDownload(match.Op)
	isUpload := match.Route.Upload && manifest.IsUpload(match.Op)
	if ck.file.signed() && (!isFile && !isUpload || host == nil || match.Route.Query != manifest.QuerySigned) {
		return manifest.RouteMatch{}, bad // a non-canonical path only on a presigned file host's route
	}
	if g.Act.Xfer == grant.XferUpload || match.Route.Upload {
		if err := grant.CheckUploadXfer(g, isUpload); err != nil {
			return manifest.RouteMatch{}, refused(8, err)
		}
		if host != nil && host.Inject() && host.SlotOf() != ck.slot {
			return manifest.RouteMatch{}, bad
		}
		if ck.file == nil {
			return manifest.RouteMatch{}, bad
		}
		ck.file.host = host
		return match, nil
	}
	if err := grant.CheckXfer(g, isFile); err != nil {
		return manifest.RouteMatch{}, refused(8, err)
	}
	if !isFile {
		return match, nil
	}
	if g.Act.Xfer != manifest.Xfer(match.Op) {
		return manifest.RouteMatch{}, refusedCode(8, grant.RefusalXferMismatch)
	}
	if host != nil && host.Inject() && host.SlotOf() != ck.slot {
		return manifest.RouteMatch{}, bad
	}
	if ck.file == nil { // step 6 ran checkFiles for every xfer grant; never nil here
		return manifest.RouteMatch{}, bad
	}
	ck.file.host = host
	return match, nil
}

// fileFailure maps the outbound's error before the stream to the frame (25 Files): REFUSED
// only for the policy codes that stop a step with nothing sent (fence_violation, ssrf_blocked, route_mismatch) and
// for response_too_large; FAILED with redirect_refused, redirect_limit, stalled or canceled; everything else, sent
// or not (no usable credential, a failed lookup), FAILED upstream_error, as for an ordinary request.
func fileFailure(code string, sent bool) (brokerv1.ExecResult_Status, string) {
	switch code {
	case grant.RefusalFenceViolation, grant.RefusalSSRFBlocked, grant.RefusalRouteMismatch,
		grant.RefusalOAuthRefreshRejected, grant.RefusalOAuthClientRejected, grant.RefusalCredentialMissing,
		grant.RefusalCredentialMoved, grant.RefusalUseNotPermitted, grant.RefusalProviderRule,
		grant.RefusalStoreUnavailable:
		if !sent {
			return brokerv1.ExecResult_REFUSED, code
		}
	case grant.RefusalResponseTooLarge:
		return brokerv1.ExecResult_REFUSED, code
	case grant.RefusalRedirectRefused, grant.RefusalRedirectLimit, grant.RefusalStalled, grant.RefusalCanceled:
		return brokerv1.ExecResult_FAILED, code
	}
	return brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
}

// fileError is a stream's end reason, carried as a context cause.
type fileError struct {
	status brokerv1.ExecResult_Status
	code   string
}

func (e *fileError) Error() string { return "file step: " + e.code }

func failedWith(code string) *fileError {
	return &fileError{status: brokerv1.ExecResult_FAILED, code: code}
}

func refusedWith(code string) *fileError {
	return &fileError{status: brokerv1.ExecResult_REFUSED, code: code}
}

// executeFile runs a file step that passed steps 1–9. On success it returns the stream frame and a FileStream that
// owns the request, the slots and the receipt; otherwise a final ExecResult with a receipt v3.
func (e *Executor) executeFile(ctx context.Context, req *brokerv1.ExecRequest, ck *checked, t0 time.Time) Result {
	hr := req.GetHttp()
	frame := &brokerv1.ExecResult{ExecId: req.GetExecId()}
	url, _ := grant.NormalizeURL(hr.GetUrl()) // step 7 hashed it, so it normalises
	var first netguard.Target                 // step 8's target; a file step always has ck.file (step 6)
	if ck.file != nil {
		first = ck.file.target
	}
	hosts := []string{receipts.Host(first)}
	fo, ok := e.c.Outbound.(FileOutbound)
	if !ok {
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts})
		return Result{Frame: frame}
	}
	maxb, redir, _ := grant.FileLimits(ck.g)
	limit := maxb
	if ck.g.Act.Xfer == grant.XferJSONBase64 {
		limit = grant.EncodedCap(maxb)
	}
	base, abort := context.WithCancelCause(ctx)
	sctx, stop := context.WithTimeoutCause(base, MaxFileDuration, failedWith(grant.RefusalStalled))
	// lim.tmo (and the request's deadline) bound the time to the first body byte (25 Streaming, Timeouts).
	tmo := fileWait(ck.g)
	if ms := req.GetDeadlineUnixMs(); ms > 0 {
		tmo = min(tmo, time.Until(time.UnixMilli(ms)))
	}
	firstByte := time.AfterFunc(max(tmo, 0), func() { abort(failedWith(grant.RefusalUpstreamError)) })
	var host *manifest.FileHost
	if ck.file != nil {
		host = ck.file.host
	}
	resp, err := fo.Download(sctx, FileCall{Call: Call{RateGroup: ck.group, Grant: ck.g, Record: ck.rec, Manifest: ck.m, Route: ck.route,
		Slot: ck.slot, Method: hr.GetMethod(), URL: url, Header: ck.header.Clone(), Redirects: redir},
		Xfer: ck.g.Act.Xfer, FileHost: host, SendPath: first.SendPath})
	if resp != nil && len(resp.Hosts) > 0 {
		hosts = resp.Hosts
	}
	if err != nil || resp == nil || resp.Body == nil {
		firstByte.Stop()
		cause := context.Cause(sctx)
		stop()
		abort(nil)
		var oe *OutboundError
		code, sent := grant.RefusalUpstreamError, true
		if errors.As(err, &oe) {
			code, sent = oe.Code, oe.Sent
		}
		var fe *fileError
		if errors.As(cause, &fe) {
			frame.Status, frame.Refusal = fe.status, fe.code
		} else {
			if frame.Status, frame.Refusal = fileFailure(code, sent); frame.Status == brokerv1.ExecResult_REFUSED {
				frame.RefusalDetail = oe.refusalDetail()
			}
		}
		fs := fileSigned{hosts: hosts}
		if resp != nil {
			fs.scrub, fs.acct = resp.Scrub, resp.Account
			for _, s := range resp.Injected {
				clear(s)
			}
		}
		e.signFile(ctx, frame, ck, t0, fs)
		return Result{Frame: frame}
	}
	h := http.Header{}
	for _, k := range FileResponseHeaders {
		if vs := resp.Header.Values(k); len(vs) > 0 {
			h[http.CanonicalHeaderKey(k)] = slices.Clone(vs)
		}
	}
	h, _, hscrub := e.c.Scanner.Scan(resp.Injected, h, nil)
	frame.Status, frame.Stream = brokerv1.ExecResult_OK, true
	frame.Http = &brokerv1.HttpResponse{Status: uint32(max(resp.Status, 0))} //nolint:gosec // G115: HTTP status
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
	acct := ck.rec.Account
	if resp.Account != "" {
		acct = resp.Account
	}
	fs := &FileStream{e: e, ck: *ck, t0: t0, id: req.GetExecId(), ctx: sctx, body: resp.Body,
		scan: leakscan.NewStream(resp.Injected, ck.g.Act.Xfer == grant.XferJSONBase64), sum: sha256.New(),
		limit: limit, status: uint(max(resp.Status, 0)), hosts: hosts, scrub: resp.Scrub + max(hscrub, 0), acct: acct,
		injected: resp.Injected, abort: abort, stop: stop, firstByte: firstByte, release: ck.release,
		buf: make([]byte, FileChunk)}
	ck.release = nil // the stream holds the slots until it finishes
	return Result{Frame: frame, Stream: fs}
}

// StreamBody is the body of a streaming execution, as the tunnel sends it (*FileStream): Next returns chunks of at
// most FileChunk bytes (io.EOF at the end, any other error a failure), Delivered records a chunk as sent, Abort ends
// the stream with a refusal code from another goroutine, and Finish ends it and returns the ExecTrailer.
type StreamBody interface {
	Next() ([]byte, error)
	Delivered(b []byte)
	Abort(code string)
	Finish(ctx context.Context) *brokerv1.ExecTrailer
}

var _ StreamBody = (*FileStream)(nil)

// FileStream is the body of a streaming file step. Next returns its chunks (each at most FileChunk bytes, leak
// scanned and within the cap); Finish ends the step and returns the ExecTrailer with the signed receipt v3. A
// FileStream must be finished: it holds the upstream request, a streaming slot and the connection's concurrency
// slot. Abort may be called concurrently with Next (the tunnel's watchdog); Next and Finish are called by one
// goroutine.
type FileStream struct {
	e     *Executor
	ck    checked
	t0    time.Time
	id    string
	ctx   context.Context
	body  io.ReadCloser
	scan  *leakscan.Stream
	sum   hash.Hash
	limit uint64

	read, returned, sent uint64
	aborted              atomic.Pointer[fileError]
	status               uint
	hosts                []string
	scrub                int
	acct                 string
	injected             [][]byte
	abort                context.CancelCauseFunc
	stop                 context.CancelFunc
	firstByte            *time.Timer
	release              func()
	buf                  []byte
	pending              []byte
	eof                  bool
	end                  *fileError // the first failure; nil while the stream is good

	once    sync.Once
	trailer *brokerv1.ExecTrailer
}

// Next returns the next chunk of the body. It returns io.EOF after the last chunk; any other error means the step
// failed (the trailer says how). It never returns a byte past the cap or a byte of a found secret.
func (s *FileStream) Next() ([]byte, error) {
	for len(s.pending) == 0 {
		if s.end != nil {
			return nil, s.end
		}
		if s.eof {
			return nil, io.EOF
		}
		n, err := s.body.Read(s.buf)
		if n > 0 {
			s.firstByte.Stop()
			s.read += uint64(n)
			if s.read > s.limit {
				return nil, s.fail(refusedWith(grant.RefusalResponseTooLarge))
			}
			out, hit := s.scan.Push(s.buf[:n])
			if hit {
				return nil, s.fail(refusedWith(grant.RefusalSecretInFile))
			}
			s.pending = out
		}
		switch {
		case errors.Is(err, io.EOF):
			s.firstByte.Stop()
			s.eof = true
			s.pending = append(s.pending, s.scan.Flush()...)
		case err != nil:
			var fe *fileError
			var oe *OutboundError
			switch {
			case errors.As(context.Cause(s.ctx), &fe):
				return nil, s.fail(fe)
			case errors.As(err, &oe):
				if oe.Code == grant.RefusalResponseTooLarge {
					return nil, s.fail(refusedWith(oe.Code))
				}
				return nil, s.fail(failedWith(oe.Code))
			}
			return nil, s.fail(failedWith(grant.RefusalUpstreamError))
		}
	}
	n := min(len(s.pending), FileChunk)
	out := s.pending[:n]
	s.pending = s.pending[n:]
	s.returned += uint64(n)
	return out, nil
}

// Delivered records b, a chunk Next returned, as sent to the gateway (in order): the trailer's body_size and
// body_sha256 and the receipt's respd cover exactly the delivered bytes, and the step ends OK only if every byte
// Next returned was delivered.
func (s *FileStream) Delivered(b []byte) {
	s.sum.Write(b)
	s.sent += uint64(len(b))
}

// Sent is the number of body bytes delivered.
func (s *FileStream) Sent() uint64 { return s.sent }

func (s *FileStream) fail(fe *fileError) error {
	if s.end == nil {
		s.end = fe
	}
	s.pending = nil
	return s.end
}

// Abort ends the stream with a refusal code (grant.RefusalStalled or grant.RefusalCanceled, status FAILED): the
// upstream request is canceled, the next Next returns the failure, and the trailer reports it even if the body had
// been read to its end. Only the first reason counts.
func (s *FileStream) Abort(code string) {
	fe := failedWith(code)
	s.aborted.CompareAndSwap(nil, fe)
	s.abort(fe)
}

// Finish ends the step: it closes the upstream, frees the slots, signs the receipt v3 and returns the trailer. A
// stream finished before Next returned io.EOF or a failure ends as canceled. It is safe to call more than once.
func (s *FileStream) Finish(ctx context.Context) *brokerv1.ExecTrailer {
	s.once.Do(func() {
		complete := s.eof && len(s.pending) == 0 && s.sent == s.returned
		if fe := s.aborted.Load(); s.end == nil && fe != nil {
			s.end = fe
		}
		if s.end == nil && !complete {
			var fe *fileError
			if errors.As(context.Cause(s.ctx), &fe) {
				s.end = fe
			} else {
				s.end = failedWith(grant.RefusalCanceled)
			}
		}
		s.firstByte.Stop()
		s.abort(nil)
		s.stop()
		_ = s.body.Close()
		if s.release != nil {
			s.release()
		}
		for _, x := range s.injected {
			clear(x)
		}
		tr := &brokerv1.ExecTrailer{ExecId: s.id, Status: brokerv1.ExecResult_OK, BodySize: s.sent,
			BodySha256: s.sum.Sum(nil), Hosts: slices.Clone(s.hosts)}
		if s.end != nil {
			tr.Status, tr.Refusal = s.end.status, s.end.code
		}
		frame := &brokerv1.ExecResult{Status: tr.Status, Refusal: tr.Refusal}
		ck := s.ck
		s.e.signFile(ctx, frame, &ck, s.t0, fileSigned{status: s.status, sum: tr.BodySha256,
			scrub: s.scrub + s.scan.Hits(), hosts: s.hosts, acct: s.acct})
		tr.Receipt, tr.ReceiptOpening = frame.GetReceipt(), frame.GetReceiptOpening()
		s.trailer = tr
	})
	return s.trailer
}

// Drain reads a whole stream without flow control and finishes it: for callers without a tunnel (tests, tools).
func Drain(ctx context.Context, s StreamBody) ([]byte, *brokerv1.ExecTrailer) {
	var out []byte
	for {
		b, err := s.Next()
		if err != nil {
			break
		}
		s.Delivered(b)
		out = append(out, b...)
	}
	return out, s.Finish(ctx)
}

// fileSigned is what a file step's receipt records beyond the grant.
type fileSigned struct {
	status uint
	sum    []byte // SHA-256 of the body as streamed; nil for none
	scrub  int
	hosts  []string
	acct   string
}

// signFile is step 13 for a file step: a receipt with the hosts of every hop, appended to the receipt log and set on frame.
// If the log could not be written, frame has none; reconciliation shows the gap.
func (e *Executor) signFile(ctx context.Context, frame *brokerv1.ExecResult, ck *checked, t0 time.Time, f fileSigned) {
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
	respd := f.sum
	if len(respd) != sha256.Size {
		h := sha256.Sum256(nil)
		respd = h[:]
	}
	acct := f.acct
	if acct == "" {
		acct = ck.rec.Account
	}
	r := grant.Receipt{Gid: g.Gid, Call: g.Call, RH: actionHash(g), St: f.status, Out: out, Ref: frame.GetRefusal(),
		Acct: acct, RespD: respd, T0: ms(t0), T1: ms(e.c.Now()), Scrub: uint(max(f.scrub, 0)), Op: g.Act.Op, Con: g.Con,
		Hosts: f.hosts, Consumer: g.Act.Consumer}
	signed, opening, err := e.c.Receipts.AppendFile(context.WithoutCancel(ctx), r)
	if err == nil {
		frame.Receipt, frame.ReceiptOpening = signed, openingFrame(opening)
	}
}
