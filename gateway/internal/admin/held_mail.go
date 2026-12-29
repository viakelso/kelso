package admin

// The owner's view of an intake connection's held mail (32 Held mail). Each route signs one owner verb
// (mailwire.VerbHeld, VerbRelease, VerbDrop) under the reserved op mailwire.OwnerOp, which no manifest declares, for
// whoever may change the connection, after the step-up the HTTP layer checked. The broker runs the verb only on an
// intake connection that withholds mail; release and drop take only messages the forwarder check holds.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// Defaults and bounds of the held mail view. heldLimitMax is the request's own bound (the OpenAPI maximum), not a
// cap on mail: the list pages by asking for fewer.
const (
	heldFolder       = "INBOX"
	heldLimitDefault = 50
	heldLimitMax     = 200
	heldWait         = 30 * time.Second
	// heldPartDepth bounds the MIME nesting the plain-text extraction follows (a safety bound: the source is
	// shown whatever its structure).
	heldPartDepth = 8
)

// ListHeldMail lists the folder's newest messages with the forwarder check's verdict and the owner's decision.
func (a *Admin) ListHeldMail(ctx context.Context, req gen.ListHeldMailRequestObject) (gen.ListHeldMailResponseObject, error) {
	args := mailwire.Args{Folder: heldFolder, Limit: heldLimitDefault}
	if b := req.Body; b != nil {
		if b.Folder != nil && *b.Folder != "" {
			args.Folder = *b.Folder
		}
		if b.Limit != nil {
			if *b.Limit < 1 || *b.Limit > heldLimitMax {
				return nil, kelso.New(problem.InvalidInput, "limit")
			}
			args.Limit = uint32(*b.Limit)
		}
	}
	res, err := a.heldVerb(ctx, req.Connection, mailwire.VerbHeld, args, "")
	if err != nil {
		return nil, err
	}
	out := gen.HeldMailList{Folder: args.Folder, Messages: []gen.HeldMail{}}
	if res.Mailbox != nil {
		out.Uidvalidity = int64(res.Mailbox.UIDValidity)
	}
	for _, h := range res.Held {
		out.Messages = append(out.Messages, heldView(h))
	}
	return gen.ListHeldMail200JSONResponse(out), nil
}

// OpenHeldMail returns one message as text: its source and its first plain-text part, decoded. Nothing in it is
// rendered or followed.
func (a *Admin) OpenHeldMail(ctx context.Context, req gen.OpenHeldMailRequestObject) (gen.OpenHeldMailResponseObject, error) {
	b := req.Body
	if b == nil || !validUID(b.Uidvalidity) || !validUID(b.Uid) {
		return nil, kelso.New(problem.InvalidInput, "folder, uidvalidity and uid")
	}
	args := mailwire.Args{Folder: b.Folder, UIDValidity: uint32(b.Uidvalidity), UIDs: []uint32{uint32(b.Uid)}} //nolint:gosec // G115: validUID
	res, err := a.heldVerb(ctx, req.Connection, mailwire.VerbHeld, args, "")
	if err != nil {
		return nil, err
	}
	if len(res.Held) != 1 || res.Raw == nil {
		return nil, kelso.New(problem.NotFound, "the message is gone")
	}
	out := gen.HeldMailMessage{Message: heldView(res.Held[0]), Source: strings.ToValidUTF8(string(res.Raw), "�")}
	if t, ok := plainText(res.Raw); ok {
		out.Text = &t
	}
	return gen.OpenHeldMail200JSONResponse(out), nil
}

// ReleaseHeldMail lets held messages through: reads, searches and the watch pass them from then on.
func (a *Admin) ReleaseHeldMail(ctx context.Context, req gen.ReleaseHeldMailRequestObject) (gen.ReleaseHeldMailResponseObject, error) {
	d, err := a.decideHeld(ctx, req.Connection, mailwire.VerbRelease, req.Body)
	if err != nil {
		return nil, err
	}
	return gen.ReleaseHeldMail200JSONResponse(d), nil
}

// DropHeldMail dismisses held messages: they stay withheld and leave the list.
func (a *Admin) DropHeldMail(ctx context.Context, req gen.DropHeldMailRequestObject) (gen.DropHeldMailResponseObject, error) {
	d, err := a.decideHeld(ctx, req.Connection, mailwire.VerbDrop, req.Body)
	if err != nil {
		return nil, err
	}
	return gen.DropHeldMail200JSONResponse(d), nil
}

func (a *Admin) decideHeld(ctx context.Context, con, verb string, b *gen.HeldMailSelection) (gen.HeldMailDecided, error) {
	if b == nil || !validUID(b.Uidvalidity) || len(b.Uids) == 0 {
		return gen.HeldMailDecided{}, kelso.New(problem.InvalidInput, "folder, uidvalidity and uids")
	}
	args := mailwire.Args{Folder: b.Folder, UIDValidity: uint32(b.Uidvalidity)} //nolint:gosec // G115: validUID
	for _, u := range b.Uids {
		if !validUID(u) {
			return gen.HeldMailDecided{}, kelso.New(problem.InvalidInput, "uids")
		}
		args.UIDs = append(args.UIDs, uint32(u)) //nolint:gosec // G115: validUID
	}
	res, err := a.heldVerb(ctx, con, verb, args, verb)
	if err != nil {
		return gen.HeldMailDecided{}, err
	}
	out := gen.HeldMailDecided{Decided: make([]int64, 0, len(res.Decided))}
	for _, u := range res.Decided {
		out.Decided = append(out.Decided, int64(u))
	}
	return out, nil
}

func validUID(v int64) bool { return v >= 1 && v <= 1<<32-1 }

// heldView is a listed message as the API shows it.
func heldView(h mailwire.Held) gen.HeldMail {
	out := gen.HeldMail{Uid: int64(h.UID), Size: h.Size, Reason: h.Reason}
	if t, err := time.Parse(time.RFC3339, h.InternalDate); err == nil {
		out.InternalDate = &t
	}
	if e := h.Envelope; e != nil {
		if e.Subject != "" {
			out.Subject = ptr(e.Subject)
		}
		if len(e.From) > 0 {
			f := e.From[0].Address
			if n := e.From[0].Name; n != "" {
				f = n + " <" + f + ">"
			}
			out.From = ptr(f)
		}
	}
	if h.Decision != "" {
		out.Decision = ptr(gen.HeldMailDecision(h.Decision))
	}
	return out
}

// heldVerb runs one owner verb at the broker holding the connection. audit names the admin event's decision for
// release and drop ("" for the reads, which are logged as connection.held_mail_read).
func (a *Admin) heldVerb(ctx context.Context, ref, verb string, args mailwire.Args, audit string) (mailwire.Result, error) {
	var out mailwire.Result
	p, c, err := a.changeableConnection(ctx, ref)
	if err != nil {
		return out, err
	}
	if c.Status != "active" {
		return out, kelso.New(problem.Conflict, "the connection is not active")
	}
	if cfg, _ := connectionConfig(c); cfg == nil || !withholds(*cfg) {
		return out, kelso.New(problem.InvalidInput, "held mail is an intake connection's that holds or drops unverified mail")
	}
	raw, err := mailwire.Encode(verb, args)
	if err != nil {
		return out, kelso.New(problem.InvalidInput, err.Error())
	}
	b, err := a.holder(ctx, c)
	if err != nil {
		return out, err
	}
	who, err := actorOf(p)
	if err != nil {
		return out, err
	}
	rh, err := mailwire.RequestHash(verb, raw, nil)
	if err != nil {
		return out, internal(err)
	}
	vc, _ := mailwire.ClassOf(verb)
	slot := brokerlocal.SlotDefault
	act := grant.Action{K: grant.ActionMail, Op: mailwire.OwnerOp, Slot: slot, Verb: verb, RH: rh}
	brk := core.BrokerID(b.ID)
	g, signed, err := a.signGrant(ctx, who, brk, c.ID, act, grant.Class{Kind: vc.Kind}, uint64(heldWait.Milliseconds())) //nolint:gosec // G115: a positive constant
	if err != nil {
		return out, err
	}
	ex := execution{gid: g.Gid, call: g.Call, status: "unknown"}
	event := "connection.held_mail_read"
	if audit != "" {
		event = "connection.held_mail_" + audit[strings.IndexByte(audit, '.')+1:]
	}
	defer func() {
		a.auditCredentialWith(ctx, p.ID, c, event, slot, ex, err, map[string]any{"op": mailwire.OwnerOp,
			"verb": verb, "folder": args.Folder, "uids": args.UIDs})
	}()
	xctx, cancel := context.WithTimeout(ctx, heldWait)
	defer cancel()
	res, err := a.cfg.Hub.Execute(xctx, core.ExecRequest{Workspace: a.cfg.Workspace, Broker: brk, Exec: &brokerv1.ExecRequest{
		ExecId: ids.New(ids.PrefixExec), Grant: signed, DeadlineUnixMs: a.cfg.Clock.Now().Add(heldWait).UnixMilli(),
		Action: &brokerv1.ExecRequest_Mail{Mail: &brokerv1.MailRequest{Verb: verb, Args: raw, CredentialSlot: slot}}}})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			err = kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
		}
		return out, err
	}
	r := res.Result
	if r == nil {
		err = kelso.New(problem.UnknownOutcome, "no result")
		return out, err
	}
	ex.receipt = receiptHash(r.GetReceipt())
	switch r.GetStatus() {
	case brokerv1.ExecResult_OK:
		ex.status = "ok"
	case brokerv1.ExecResult_REFUSED:
		code := r.GetRefusal()
		if len(code) > 64 {
			code = "refused"
		}
		ex.status, ex.refusal = "refused", code
		err = &kelso.Error{Code: problem.BrokerRefused, Detail: "the broker refused the held mail request", Refusal: code}
		return out, err
	case brokerv1.ExecResult_FAILED:
		ex.status = "failed"
		err = &kelso.Error{Code: problem.UpstreamError, Detail: "the broker could not read the mailbox"}
		return out, err
	default:
		err = kelso.New(problem.UnknownOutcome, "broker")
		return out, err
	}
	m := r.GetMail()
	if m == nil || m.GetBodySize() != uint64(len(res.Body)) || json.Unmarshal(res.Body, &out) != nil {
		err = kelso.New(problem.UpstreamError, "the mail result is not the expected JSON")
		return out, err
	}
	switch out.Code { // an error here also makes the audit entry's outcome say the decision didn't happen
	case mailwire.CodeUIDValidity:
		err = kelso.New(problem.Conflict, "the folder changed (uidvalidity); list it again")
		return out, err
	case mailwire.CodeNotFound:
		err = kelso.New(problem.NotFound, "a message is gone")
		return out, err
	case "not_held":
		err = kelso.New(problem.Conflict, "a message is not held by the forwarder check")
		return out, err
	}
	return out, nil
}

// withholds reports whether a connection's config makes it an intake connection that withholds mail.
func withholds(cfg map[string]string) bool {
	in, ok := mailwire.ParseIntake(cfg)
	return ok && in.Withholds()
}

// plainText is a message's first text/plain part, decoded (transfer encoding only; a charset other than UTF-8 or
// ASCII shows as replacement characters where its bytes aren't UTF-8). ok is false when there is none.
func plainText(raw []byte) (string, bool) {
	msg, err := mail.ReadMessage(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return "", false
	}
	return textOf(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), msg.Body, 0)
}

func textOf(ctype, cte string, body io.Reader, depth int) (string, bool) {
	mt, params, err := mime.ParseMediaType(ctype)
	if ctype == "" || err != nil {
		mt, params = "text/plain", nil
	}
	switch {
	case mt == "text/plain":
		b, err := io.ReadAll(decodeCTE(cte, body))
		if err != nil && len(b) == 0 {
			return "", false
		}
		if !utf8.Valid(b) {
			return strings.ToValidUTF8(string(b), "�"), true
		}
		return string(b), true
	case strings.HasPrefix(mt, "multipart/") && params["boundary"] != "" && depth < heldPartDepth:
		mr := multipart.NewReader(body, params["boundary"])
		for {
			part, err := mr.NextRawPart()
			if err != nil {
				return "", false
			}
			if t, ok := textOf(part.Header.Get("Content-Type"), part.Header.Get("Content-Transfer-Encoding"), part, depth+1); ok {
				return t, true
			}
		}
	}
	return "", false
}

func decodeCTE(cte string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, r) // the decoder skips line breaks
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// receiptHash is the SHA-256 of a signed receipt, nil for none.
func receiptHash(rc []byte) []byte {
	if len(rc) == 0 {
		return nil
	}
	h := sha256.Sum256(rc)
	return h[:]
}
