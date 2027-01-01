package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// openSMTP connects, secures and authenticates one submission session (RFC 6409): implicit TLS (port 465), or
// STARTTLS as a required upgrade, then AUTH PLAIN, or AUTH LOGIN when the server offers only that. The replies up to
// here share one allowance of its size (submitter.answer).
func (t *Transport) openSMTP(ctx context.Context, ep endpoint, login string, cred store.Credential) (*submitter, error) {
	ctx = admissionContext(ctx, cred)
	password, err := cred.SecretFor(ep.server())
	if err != nil {
		return nil, movedPassword(err)
	}
	conn, err := t.dial(ctx, ep)
	if err != nil {
		return nil, err
	}
	m := &meter{limit: func() int64 { return t.c.MaxReply }}
	c, err := t.signInSMTP(ctx, meteredConn{conn, m}, ep, login, password)
	if err != nil {
		return nil, m.refusal(err, false)
	}
	return &submitter{Client: c, answer: m}, nil
}

// submitter is an SMTP client with the meter of its connection. TLS runs above this meter, since the library makes the
// TLS connection of a STARTTLS itself, so the handshake counts towards the sign-in's allowance.
type submitter struct {
	*smtp.Client
	answer *meter
}

// signInSMTP is openSMTP on a connection.
func (t *Transport) signInSMTP(ctx context.Context, conn net.Conn, ep endpoint, login string, password []byte) (*smtp.Client, error) {
	var err error
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var c *smtp.Client
	switch ep.tls {
	case TLSStartTLS:
		// NewClientStartTLS sends EHLO and STARTTLS and fails when the server doesn't offer it or refuses it; there
		// is no plaintext fallback. The handshake runs with the EHLO below, which the library sends again over TLS.
		c, err = smtp.NewClientStartTLS(conn, t.tlsConfig(ep, ""))
		if err != nil {
			_ = conn.Close()
			return nil, tlsError(err)
		}
		if err := c.Hello(t.c.Hostname); err != nil {
			_ = c.Close()
			return nil, handshakeOr(err, "no EHLO answer")
		}
		if _, ok := c.TLSConnectionState(); !ok {
			_ = c.Close()
			return nil, fail(RefusalTLSRequired, false, "no TLS after STARTTLS")
		}
	default:
		tc := tls.Client(conn, t.tlsConfig(ep, "smtp"))
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, tlsError(err)
		}
		c = smtp.NewClient(tc)
		if err := c.Hello(t.c.Hostname); err != nil {
			_ = c.Close()
			return nil, fail(grant.RefusalUpstreamError, false, "no EHLO answer")
		}
	}
	pw := string(password)
	var a sasl.Client
	switch {
	case c.SupportsAuth(sasl.Plain):
		a = sasl.NewPlainClient("", login, pw)
	case c.SupportsAuth(sasl.Login):
		a = sasl.NewLoginClient(login, pw)
	default:
		_ = c.Close()
		return nil, fail(RefusalAuthFailed, false, "no usable authentication")
	}
	if err := t.admitAuth(ctx, ep); err != nil {
		_ = c.Close()
		return nil, err
	}
	markInputSent(ctx)
	if err := c.Auth(a); err != nil {
		_ = c.Close()
		return nil, fail(RefusalAuthFailed, false, "authentication failed")
	}
	return c, nil
}

// handshakeOr maps an error of the first command over TLS: a handshake failure (the pin, an unverified
// certificate), else upstream_error.
func handshakeOr(err error, cause string) error {
	var rec tls.RecordHeaderError
	var cv *tls.CertificateVerificationError
	if errors.Is(err, errPin) || errors.As(err, &cv) || errors.As(err, &rec) {
		return tlsError(err)
	}
	var ae tls.AlertError
	if errors.As(err, &ae) {
		return tlsError(err)
	}
	return fail(grant.RefusalUpstreamError, false, cause)
}

// replyResult maps a server reply that refused the submission.
func replyResult(se *smtp.SMTPError) mailwire.Result {
	r := mailwire.Result{Status: mailwire.StatusNo, Code: mailwire.CodeRejected, SMTP: uint32(se.Code)} //nolint:gosec // G115: a 3-digit reply code
	if se.Code >= 400 && se.Code < 500 {
		r.Code = mailwire.CodeDeferred
	}
	return r
}

func ascii(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

// submit runs smtp.submit: MAIL FROM the validated envelope sender, RCPT TO each recipient, DATA the bytes the
// grant's rh binds. A refusal before the end of DATA is a result (nothing was accepted); a failure after the final
// dot was sent and before the reply is an unknown outcome (Sent).
func (t *Transport) submit(ctx context.Context, c verify.MailCall, ep endpoint) (*verify.MailResponse, error) {
	return t.submitStream(ctx, c, ep, nil, 0)
}

// submitStream is submit with a streamed message: c.Body (the header and what follows it up to the first staged
// file, checked whole), then size bytes of rest. A Read error of rest ends the session before the final dot: the
// server accepts nothing.
func (t *Transport) submitStream(ctx context.Context, c verify.MailCall, ep endpoint, rest io.Reader, size int64) (*verify.MailResponse, error) {
	m := &c.Manifest.Manifest
	senders := mailwire.Senders(c.Record.Config)
	if rule, ok := mailwire.CheckSubmitBody(c.Body, c.Args.From, senders); !ok {
		code := grant.RefusalRequestMismatch
		if rule == "sender_not_allowed" {
			code = RefusalSenderNotAllowed
		}
		return &verify.MailResponse{}, fail(code, false, "submission refused: "+rule)
	}
	login, cred, err := t.credential(ctx, m, c.Record, c.Slot, ep, []string{c.Grant.Act.Consumer})
	if err != nil {
		return &verify.MailResponse{}, err
	}
	injected := [][]byte{cred.SecretUnsent()}
	resp := func(r mailwire.Result) (*verify.MailResponse, error) {
		return &verify.MailResponse{Result: r, Injected: injected}, nil
	}
	cl, err := t.openSMTP(ctx, ep, login, cred)
	if err != nil {
		return &verify.MailResponse{Injected: injected}, err
	}
	defer func() { _ = cl.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
	defer stop()

	total := int64(len(c.Body)) + size
	if limit, ok := cl.MaxMessageSize(); ok && limit > 0 && total > int64(limit) {
		_ = cl.Quit()
		return resp(mailwire.Result{Status: mailwire.StatusNo, Code: mailwire.CodeTooLarge})
	}
	opts := &smtp.MailOptions{Size: total}
	if ok, _ := cl.Extension("8BITMIME"); ok && (rest != nil || !ascii(c.Body)) {
		opts.Body = smtp.Body8BitMIME // a streamed message's bytes are not all known yet
	}
	refused := func(err error) (*verify.MailResponse, error) {
		var se *smtp.SMTPError
		if errors.As(err, &se) {
			_ = cl.Quit()
			return resp(replyResult(se))
		}
		return &verify.MailResponse{Injected: injected}, cl.answer.refusal(fail(grant.RefusalUpstreamError, false, "the SMTP session failed"), false)
	}
	cl.answer.fresh()
	if err := cl.Mail(c.Args.From, opts); err != nil {
		return refused(err)
	}
	for _, to := range c.Args.Rcpt {
		cl.answer.fresh()
		if err := cl.Rcpt(to, nil); err != nil {
			return refused(err)
		}
	}
	cl.answer.fresh()
	w, err := cl.Data()
	if err != nil {
		return refused(err)
	}
	if _, err := w.Write(c.Body); err != nil {
		// Bytes of the message may have left, but without the final dot the server accepts nothing.
		return &verify.MailResponse{Injected: injected}, fail(grant.RefusalUpstreamError, false, "the SMTP session failed")
	}
	if rest != nil {
		// A cut or a mismatch fails the read before the last bytes; the session then closes without the final dot.
		if n, err := io.Copy(w, io.LimitReader(rest, size)); err != nil || n != size {
			return &verify.MailResponse{Injected: injected}, errStreamCut
		}
		if n, err := rest.Read(make([]byte, 1)); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			return &verify.MailResponse{Injected: injected}, errStreamCut
		}
	}
	cl.answer.fresh()
	if _, err := w.CloseWithResponse(); err != nil {
		var se *smtp.SMTPError
		if errors.As(err, &se) {
			_ = cl.Quit()
			return resp(replyResult(se))
		}
		// The final dot may have reached the server and the message may be queued: unknown outcome.
		return &verify.MailResponse{Injected: injected}, cl.answer.refusal(fail(grant.RefusalUpstreamError, true, "no reply to the end of DATA"), true)
	}
	_ = cl.Quit()
	return resp(mailwire.Result{Status: mailwire.StatusOK, SMTP: 250})
}
