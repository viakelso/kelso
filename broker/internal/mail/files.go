package mail

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime/quotedprintable"
	"strings"
	"sync"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// Mail file steps (32 Attachments): a MIME part streamed out of the server, decoded on the way, and a message with
// staged files streamed into an APPEND literal or the DATA of a submission.

var _ verify.MailFiles = (*Transport)(nil)

// Part implements verify.MailFiles: imap.fetch_part of one message as a stream. The session is held until the
// stream ends; a stream closed before its end closes the session (the rest of the literal is never read).
func (t *Transport) Part(ctx context.Context, c verify.MailCall) (*verify.MailPart, error) {
	if c.Manifest == nil || c.Verb != mailwire.VerbFetchPart || len(c.Args.UIDs) != 1 {
		return nil, fail(grant.RefusalUpstreamError, false, "not a part download")
	}
	ep, err := endpointOf(&c.Manifest.Manifest, c.Record, c.Slot, c.Verb)
	if err != nil {
		return nil, err
	}
	s, release, injected, err := t.acquire(ctx, &c.Manifest.Manifest, c.Record, c.Slot, ep, []string{c.Grant.Act.Consumer})
	if err != nil {
		return &verify.MailPart{Injected: injected}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.c.Close() })
	answer := func(r mailwire.Result) (*verify.MailPart, error) {
		release(stop())
		return &verify.MailPart{Result: r, Injected: injected}, nil
	}
	failed := func(err error) (*verify.MailPart, error) {
		stop()
		release(false)
		err = s.c.answer.refusal(err, false)
		if r, ok := statusOf(err); ok {
			return &verify.MailPart{Result: r, Injected: injected}, nil
		}
		var oe *verify.OutboundError
		if errors.As(err, &oe) {
			return &verify.MailPart{Injected: injected}, err
		}
		return &verify.MailPart{Injected: injected}, fail(grant.RefusalUpstreamError, false, "the IMAP session failed")
	}
	a := c.Args
	if g := t.intakeOf(c.Record); g != nil {
		// A message the intake check holds is refused held for a part download too (gateIntake).
		keep, held, stale, err := gateIntake(s.c, a.Folder, true, a.UIDValidity, a.UIDs, *g, c.MaxResponseBytes)
		switch {
		case err != nil:
			return failed(err)
		case stale != nil:
			return answer(*stale)
		case len(keep) != 1:
			return answer(heldOrGone(held))
		}
	}
	enc, res, err := partEncoding(s.c, a)
	if err != nil {
		return failed(err)
	}
	if res != nil {
		return answer(*res)
	}
	pr, pw := io.Pipe()
	body := &partBody{pr: pr, done: make(chan struct{}), closeSession: func() { _ = s.c.Close() }}
	go func() {
		defer close(body.done)
		found := false
		path := partPath(a.Part)
		err := fetch(s.c, a.UIDs, &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{{Part: path, Peek: true}}},
			func(uid uint32, it imapclient.FetchItemData) error {
				bs, ok := it.(imapclient.FetchItemDataBodySection)
				if uid != a.UIDs[0] || !ok || bs.Literal == nil || found {
					return nil
				}
				found = true
				_, err := io.Copy(pw, decoder(enc, bs.Literal))
				return err
			})
		if err == nil && !found {
			err = errors.New("mail: the part's literal is missing")
		}
		err = s.c.answer.refusal(err, false)
		good := stop() && err == nil
		body.mu.Lock()
		good = good && !body.closed // a Close that raced the end may have closed the session
		body.finished = true
		body.mu.Unlock()
		release(good)
		_ = pw.CloseWithError(err) // nil: io.EOF
	}()
	return &verify.MailPart{Body: body, Injected: injected}, nil
}

// partEncoding opens the folder (EXAMINE, the UIDVALIDITY checked) and reads the message's body structure: the
// part's transfer encoding, or the answer when the message or the part is not there.
func partEncoding(c *client, a mailwire.Args) (string, *mailwire.Result, error) {
	sd, stale, err := open(c, a.Folder, false, a.UIDValidity)
	if err != nil {
		return "", nil, err
	}
	if stale != nil {
		return "", stale, nil
	}
	var bstruct imap.BodyStructure
	err = fetch(c, a.UIDs, &imap.FetchOptions{BodyStructure: &imap.FetchItemBodyStructure{Extended: true}},
		func(uid uint32, it imapclient.FetchItemData) error {
			if bs, ok := it.(imapclient.FetchItemDataBodyStructure); ok && uid == a.UIDs[0] {
				bstruct = bs.BodyStructure
			}
			return nil
		})
	if err != nil {
		return "", nil, err
	}
	var part *imap.BodyStructureSinglePart
	if bstruct != nil {
		part = findPart(bstruct, partPath(a.Part))
	}
	if part == nil {
		return "", &mailwire.Result{Status: mailwire.StatusOK, Code: mailwire.CodeNotFound, Mailbox: mailboxOf(a.Folder, sd)}, nil
	}
	return part.Encoding, nil, nil
}

// decoder removes a part's transfer encoding as it streams (decode, for a whole part). Whitespace in base64 is
// skipped, as decode does.
func decoder(encoding string, r io.Reader) io.Reader {
	switch strings.ToLower(encoding) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &skipSpace{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// skipSpace drops spaces and tabs (base64.NewDecoder skips CR and LF itself).
type skipSpace struct{ r io.Reader }

func (s *skipSpace) Read(p []byte) (int, error) {
	for {
		n, err := s.r.Read(p)
		j := 0
		for _, b := range p[:n] {
			if b != ' ' && b != '\t' {
				p[j] = b
				j++
			}
		}
		if j > 0 || err != nil {
			return j, err
		}
	}
}

// partBody is a part's stream. Close before the end closes the session, so the fetch stops at once instead of
// reading the rest of the literal.
type partBody struct {
	pr           *io.PipeReader
	done         chan struct{}
	closeSession func()

	mu       sync.Mutex
	closed   bool // Close ran
	finished bool // the fetch ended and its session went back (or was closed)
}

func (b *partBody) Read(p []byte) (int, error) { return b.pr.Read(p) }

func (b *partBody) Close() error {
	// The pipe first: a fetch blocked writing the part fails at once. The session is closed without the lock: the
	// client's Close waits for its reader, which may be handing the fetch goroutine data that needs the lock. A
	// fetch that ends meanwhile sees closed and doesn't return the session to the pool.
	_ = b.pr.Close()
	b.mu.Lock()
	first := !b.closed
	b.closed = true
	shut := first && !b.finished
	b.mu.Unlock()
	if shut {
		b.closeSession()
	}
	<-b.done
	return nil
}

// Send implements verify.MailFiles: imap.append or smtp.submit of c.Body followed by size bytes of rest.
func (t *Transport) Send(ctx context.Context, c verify.MailCall, rest io.Reader, size int64) (*verify.MailResponse, error) {
	if c.Manifest == nil || !mailwire.HasBody(c.Verb) || rest == nil || size < 0 {
		return nil, fail(grant.RefusalUpstreamError, false, "not a message")
	}
	ep, err := endpointOf(&c.Manifest.Manifest, c.Record, c.Slot, c.Verb)
	if err != nil {
		return nil, err
	}
	if mailwire.IsSMTP(c.Verb) {
		return t.submitStream(ctx, c, ep, rest, size)
	}
	s, release, injected, err := t.acquire(ctx, &c.Manifest.Manifest, c.Record, c.Slot, ep, []string{c.Grant.Act.Consumer})
	if err != nil {
		return &verify.MailResponse{Injected: injected}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.c.Close() })
	res, sent, err := func() (res mailwire.Result, sent bool, err error) {
		defer func() {
			if v := recover(); v != nil {
				res, err = mailwire.Result{}, errors.New("mail: append panicked")
			}
		}()
		return appendStream(s.c, c.Args, c.Body, rest, size)
	}()
	expired := !stop()
	err = s.c.answer.refusal(err, sent)
	if err != nil {
		if r, ok := statusOf(err); ok && !expired {
			release(true)
			return &verify.MailResponse{Result: r, Injected: injected}, nil
		}
	}
	release(err == nil && !expired)
	if err != nil || expired {
		var oe *verify.OutboundError
		if errors.As(err, &oe) {
			return &verify.MailResponse{Injected: injected}, err
		}
		return &verify.MailResponse{Injected: injected}, fail(grant.RefusalUpstreamError, sent, "the IMAP session failed")
	}
	if res.Status == "" {
		res.Status = mailwire.StatusOK
	}
	return &verify.MailResponse{Result: res, Injected: injected}, nil
}
