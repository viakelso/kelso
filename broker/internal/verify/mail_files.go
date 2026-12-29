package verify

// Mail file steps (32 Attachments; 25 Files). A mail action may carry the file markers:
//
//   - xfer mime_part on imap.fetch_part (a mail download op's file route): step 6 checks the files ceiling and takes
//     a streaming slot as for any file step; step 7 hashes the verb as any mail verb; step 8 requires the route's
//     file: true on a mail download op and lim.maxb. The transport decodes the part from its transfer encoding as
//     it streams it (MailFiles.Part), and the FileStream caps it at lim.maxb, scans it for the connection's secrets
//     and ends it with a receipt v3 naming the IMAP server. A message or part that is not there (gone, another
//     UIDVALIDITY, withheld by the intake check) answers OK without a stream and with the mail status no.
//   - xfer upload with up on imap.append or smtp.submit (an upload: true route of a mail upload op): step 7 hashes
//     the arguments with the upload digest (grant.MailUploadRequestHash) and checks the body size; step 8 checks the
//     envelope sender. The message streams from the tunnel through an uploadReader; its prefix (the header, the
//     text and the first part's headers) is read first and checked as a whole submission's header is
//     (mailwire.CheckSubmitBody), and every byte after it for a bare CR. The transport sends the APPEND literal or
//     the DATA as it reads it (MailFiles.Send): on a mismatch or a cut the read fails before the last bytes and the
//     transport drops the session without ending the literal or the DATA, so the server stores and sends nothing.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// MailFiles runs the mail file steps; the mail transport implements it beside Mail.
type MailFiles interface {
	// Part streams one MIME part of a message, decoded from its transfer encoding. A part that is not there is a
	// MailPart without Body whose Result says why.
	Part(ctx context.Context, c MailCall) (*MailPart, error)
	// Send runs imap.append or smtp.submit with a streamed message: c.Body, then size bytes of body. A Read error
	// of body ends the session without ending the literal or the DATA.
	Send(ctx context.Context, c MailCall, body io.Reader, size int64) (*MailResponse, error)
}

// MailPart is a part's stream, or the answer without one.
type MailPart struct {
	Body     io.ReadCloser
	Result   mailwire.Result
	Injected [][]byte
}

// mailFileRoute is step 8's check of a mail route against the grant's xfer marker: a file: true route runs only as
// a part download with lim.maxb, an upload: true route only as an upload, and a marker only on such a route.
func mailFileRoute(g grant.Grant, op manifest.Op, rt manifest.Route, ck *checked) *refusal {
	xm := refusedCode(8, grant.RefusalXferMismatch)
	switch g.Act.Xfer {
	case "":
		if rt.File || rt.Upload {
			return xm
		}
		return nil
	case grant.XferMimePart:
		if !rt.File || !manifest.IsMailDownload(op) {
			return xm
		}
		if _, _, ok := grant.FileLimits(g); !ok {
			return xm
		}
	case grant.XferUpload:
		if !rt.Upload || !manifest.IsUpload(op) {
			return xm
		}
	default:
		return xm
	}
	if ck.file == nil || fileProtocol < grant.MailFilesProtocol { // step 6 ran checkFiles for every xfer grant
		return refusedCode(8, grant.RefusalRouteMismatch)
	}
	return nil
}

// mailHosts is the receipt's host list of a mail file step: the server of the verb, host:port.
func mailHosts(ck *checked) []string {
	if ck.mail == nil {
		return nil
	}
	e, ok := manifest.MailEndpoint(ck.rec, ck.slot, ck.mail.verb)
	if !ok || e.Port == nil {
		return nil
	}
	return []string{manifest.MailReceiptHost(e)}
}

// mailFailure sets a frame for a transport error, as executeMail does: a refusal when nothing reached the
// server, an unknown outcome for a write that may have, a failure otherwise.
func mailFailure(frame *brokerv1.ExecResult, err error, write bool) {
	var oe *OutboundError
	code, sent := grant.RefusalUpstreamError, true
	if errors.As(err, &oe) {
		code, sent = oe.Code, oe.Sent
	}
	switch {
	case !sent:
		frame.Status, frame.Refusal = brokerv1.ExecResult_REFUSED, code
		if code == grant.RefusalUpstreamError {
			frame.Status = brokerv1.ExecResult_FAILED
		}
		if code == grant.RefusalEndpointUnreachable && oe != nil {
			frame.RefusalDetail = oe.Detail
		}
	case write:
		frame.Status, frame.Refusal = brokerv1.ExecResult_UNKNOWN_OUTCOME, code
	default:
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, code
	}
}

// executeMailPart runs a part download that passed steps 1–9 (see the comment at the top of this file).
func (e *Executor) executeMailPart(ctx context.Context, req *brokerv1.ExecRequest, ck *checked, t0 time.Time) Result {
	frame := &brokerv1.ExecResult{ExecId: req.GetExecId()}
	hosts := mailHosts(ck)
	mf, ok := e.c.Mail.(MailFiles)
	if !ok || ck.mail == nil {
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts})
		return Result{Frame: frame}
	}
	maxb, _, _ := grant.FileLimits(ck.g)
	base, abort := context.WithCancelCause(ctx)
	sctx, stop := context.WithTimeoutCause(base, MaxFileDuration, failedWith(grant.RefusalStalled))
	tmo := fileWait(ck.g)
	if ms := req.GetDeadlineUnixMs(); ms > 0 {
		tmo = min(tmo, time.Until(time.UnixMilli(ms)))
	}
	firstByte := time.AfterFunc(max(tmo, 0), func() { abort(failedWith(grant.RefusalUpstreamError)) })
	part, err := mf.Part(sctx, MailCall{Grant: ck.g, Record: ck.rec, Manifest: ck.m, Slot: ck.slot, Verb: ck.mail.verb,
		Args: ck.mail.args, MaxResponseBytes: int64(min(maxb, uint64(1)<<62))})
	if err != nil || part == nil || part.Body == nil {
		firstByte.Stop()
		cause := context.Cause(sctx)
		stop()
		abort(nil)
		var fe *fileError
		switch {
		case err != nil && errors.As(cause, &fe):
			frame.Status, frame.Refusal = fe.status, fe.code
		case err != nil:
			mailFailure(frame, err, false)
		case part == nil:
			frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		default:
			// The server answered without the part: the gateway reads any status but ok as a part that is gone.
			st := part.Result.Status
			if st == "" || st == mailwire.StatusOK {
				st = mailwire.StatusNo
			}
			frame.Status = brokerv1.ExecResult_OK
			frame.Mail = &brokerv1.MailResponse{Status: st, Code: part.Result.Code}
		}
		if part != nil {
			for _, s := range part.Injected {
				clear(s)
			}
		}
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts})
		return Result{Frame: frame}
	}
	frame.Status, frame.Stream = brokerv1.ExecResult_OK, true
	frame.Mail = &brokerv1.MailResponse{Status: mailwire.StatusOK}
	fs := &FileStream{e: e, ck: *ck, t0: t0, id: req.GetExecId(), ctx: sctx, body: part.Body,
		scan: leakscan.NewStream(part.Injected, false), sum: sha256.New(), limit: maxb, hosts: hosts,
		acct: ck.rec.Account, injected: part.Injected, abort: abort, stop: stop, firstByte: firstByte,
		release: ck.release, buf: make([]byte, FileChunk)}
	ck.release = nil // the stream holds the slots until it finishes
	return Result{Frame: frame, Stream: fs}
}

// errBareCR is a streamed message with a CR that no LF follows.
var errBareCR = errors.New("a bare CR in the message")

// crlfReader fails on a CR that no LF follows (a lenient server could read "<CR>.<CR><LF>" as the end of DATA, and
// a header line split by one hides a field). cr says whether the bytes before ended in a CR.
type crlfReader struct {
	r   io.Reader
	cr  bool
	bad bool
}

func (c *crlfReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	for _, b := range p[:n] {
		if c.cr && b != '\n' {
			c.bad = true
			return 0, errBareCR
		}
		c.cr = b == '\r'
	}
	if errors.Is(err, io.EOF) && c.cr {
		c.bad = true
		return 0, errBareCR
	}
	return n, err
}

// executeMailUpload runs a mail upload that passed steps 1–9 (see the comment at the top of this file), then steps
// 12 and 13 with a receipt v3.
func (e *Executor) executeMailUpload(ctx context.Context, req *brokerv1.ExecRequest, ck *checked, body io.Reader, t0 time.Time) Result {
	frame := &brokerv1.ExecResult{ExecId: req.GetExecId()}
	hosts := mailHosts(ck)
	mf, ok := e.c.Mail.(MailFiles)
	if !ok || ck.mail == nil {
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts})
		return Result{Frame: frame}
	}
	sctx, stop := context.WithTimeout(ctx, MaxFileDuration)
	defer stop()
	up := *ck.g.Act.Up
	ur := newUploadReader(body, up)
	enc := grant.EncodeBody(ur, up)
	mismatch := func(code string) Result {
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, code
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts})
		return Result{Frame: frame}
	}
	// The prefix is the message's header, its text and the first part's headers: read it whole (at most
	// grant.MaxMailEnvelope) and check it before a byte goes to the server.
	prefix := make([]byte, up.PSz)
	if _, err := io.ReadFull(enc, prefix); err != nil {
		return mismatch(grant.RefusalUploadMismatch)
	}
	if h := sha256.Sum256(prefix); !bytes.Equal(h[:], up.PH) {
		return mismatch(grant.RefusalUploadMismatch)
	}
	if mailwire.IsSMTP(ck.mail.verb) {
		if rule, ok := mailwire.CheckSubmitBody(prefix, ck.mail.args.From, mailwire.Senders(ck.rec.Config)); !ok {
			code := grant.RefusalRequestMismatch
			if rule == RefusalSenderNotAllowed {
				code = RefusalSenderNotAllowed
			}
			frame.Status, frame.Refusal = brokerv1.ExecResult_REFUSED, code
			e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts})
			return Result{Frame: frame}
		}
	}
	rest := &crlfReader{r: enc, cr: len(prefix) > 0 && prefix[len(prefix)-1] == '\r'}
	for i, b := range prefix { // the prefix's own CRs (CheckSubmitBody checked a submission's)
		if b == '\r' && i+1 < len(prefix) && prefix[i+1] != '\n' {
			return mismatch(grant.RefusalRequestMismatch)
		}
	}
	maxb := e.responseLimit(ck)
	size := int64(up.SentSize() - up.PSz) //nolint:gosec // G115: ≤ 4/3 × the files' bytes and the envelope
	resp, err := mf.Send(sctx, MailCall{Grant: ck.g, Record: ck.rec, Manifest: ck.m, Slot: ck.slot,
		Verb: ck.mail.verb, Args: ck.mail.args, Body: prefix, Write: true, MaxResponseBytes: maxb}, rest, size)
	if resp != nil {
		defer func() {
			for _, s := range resp.Injected {
				clear(s)
			}
		}()
	}
	failed, verified := ur.state()
	switch {
	case failed:
		// The staged bytes differed from the grant or were cut: the literal or the DATA never ended.
		return mismatch(grant.RefusalUploadMismatch)
	case rest.bad:
		return mismatch(grant.RefusalRequestMismatch)
	case err != nil:
		mailFailure(frame, err, verified)
		e.signFile(ctx, frame, ck, t0, fileSigned{hosts: hosts})
		return Result{Frame: frame}
	}
	smtp := uint(resp.Result.SMTP)
	out, err := json.Marshal(resp.Result)
	if err != nil || int64(len(out)) > maxb {
		frame.Status, frame.Refusal = brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalResponseTooLarge
		e.signFile(ctx, frame, ck, t0, fileSigned{status: smtp, hosts: hosts})
		return Result{Frame: frame}
	}
	_, out, scrub := e.c.Scanner.Scan(resp.Injected, nil, out)
	frame.Status = brokerv1.ExecResult_OK
	frame.Mail = &brokerv1.MailResponse{Status: resp.Result.Status, Code: resp.Result.Code,
		SmtpCode: resp.Result.SMTP, BodySize: uint64(len(out))}
	sum := sha256.Sum256(out)
	e.signFile(ctx, frame, ck, t0, fileSigned{status: smtp, sum: sum[:], scrub: max(scrub, 0), hosts: hosts})
	return Result{Frame: frame, Body: out}
}
