package verify

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// MailCall is one mail verb that passed steps 1–9 (ADR-0060). The mail transport performs steps 10 and 11 with it:
// the server is the slot's imap:// or submission:// fence entry of Record, reached through the SSRF guard, and the
// command is built from Args with the libraries' typed API.
type MailCall struct {
	Grant    grant.Grant
	Record   brokerlocal.ConnectionRecord
	Manifest *state.Manifest
	Slot     string
	Verb     string
	Args     mailwire.Args // parsed and validated (mailwire.Parse)
	Body     []byte        // imap.append's message, smtp.submit's DATA
	// Write is the class the broker checked. After a write was sent, a lost answer is UNKNOWN_OUTCOME.
	Write bool
	// MaxResponseBytes caps the literals the transport reads.
	MaxResponseBytes int64
	// DraftsOnly limits imap.expunge to messages flagged \Draft: the grant lacks the destructive effect the verb
	// carries (a draft update or send removes the old draft, nothing else).
	DraftsOnly bool
}

// MailResponse is a verb's answer, before step 12.
type MailResponse struct {
	Result mailwire.Result
	// Injected lists the secret values the call used, so step 12 can replace echoes of them. The executor clears
	// it after the scan.
	Injected [][]byte
}

// Mail runs mail verbs (the broker's mail transport). Errors are *OutboundError.
type Mail interface {
	Exec(ctx context.Context, c MailCall) (*MailResponse, error)
}

// mailState is what steps 7 and 8 established for a mail action.
type mailState struct {
	verb       string
	args       mailwire.Args
	draftsOnly bool
}

// matchMail is step 7 for a mail action: the verb, the slot and the request hash over the arguments and body.
func (e *Executor) matchMail(c *brokerv1.MailRequest, body []byte, ck *checked) *refusal {
	g := ck.g
	mismatch := refusedCode(7, grant.RefusalRequestMismatch)
	if g.Act.K != grant.ActionMail || c == nil || c.GetVerb() != g.Act.Verb || !mailwire.Known(c.GetVerb()) {
		return mismatch
	}
	slot := slotOf(c.GetCredentialSlot())
	if slot != slotOf(g.Act.Slot) || slot == brokerlocal.SlotApp || !slices.Contains(ck.rec.Slots, slot) {
		return mismatch
	}
	if len(c.GetArgs()) > mailwire.MaxArgsBytes {
		return mismatch
	}
	var rh []byte
	args, err := mailwire.Parse(c.GetVerb(), c.GetArgs())
	if err != nil {
		return mismatch
	}
	switch g.Act.Xfer {
	case "":
		if c.GetBodySize() != uint64(len(body)) || uint64(len(body)) > e.maxRequest.Load() {
			return mismatch
		}
		if !mailwire.HasBody(c.GetVerb()) && len(body) > 0 {
			return mismatch
		}
		rh, err = mailwire.RequestHash(c.GetVerb(), c.GetArgs(), body)
	case grant.XferMimePart: // a part download (mail_files.go): imap.fetch_part of one message, no body
		if !mailwire.IsFilePart(c.GetVerb()) || len(args.UIDs) != 1 || c.GetBodySize() != 0 || len(body) > 0 {
			return mismatch
		}
		rh, err = mailwire.RequestHash(c.GetVerb(), c.GetArgs(), nil)
	case grant.XferUpload: // a message with staged files (mail_files.go): the body streams through ExecUpload
		if !mailwire.HasBody(c.GetVerb()) || body != nil || g.Act.Up == nil || c.GetBodySize() != g.Act.Up.BodySize() {
			return mismatch
		}
		rh, err = grant.MailUploadRequestHash(c.GetVerb(), c.GetArgs(), *g.Act.Up)
	default:
		return mismatch
	}
	if err != nil || !grant.EqualHash(rh, g.Act.RH) {
		return mismatch
	}
	ck.slot = slot
	ck.mail = &mailState{verb: c.GetVerb(), args: args}
	return nil
}

// matchMailRoute is step 8 for a mail action: the op declares the verb on the slot, its class is no weaker than the
// grant's, a write needs read-write access, every folder lies inside the connection's folder limit, and a
// submission's envelope and header senders are the connection's own.
func (e *Executor) matchMailRoute(body []byte, ck *checked) *refusal {
	bad := refusedCode(8, grant.RefusalRouteMismatch)
	g := ck.g
	if ck.m == nil || ck.mail == nil || !ck.m.Manifest.IsMail() {
		return bad
	}
	if g.Act.Op == mailwire.OwnerOp {
		return matchOwnerRoute(ck)
	}
	if mailwire.IsOwnerVerb(ck.mail.verb) {
		return bad
	}
	op, ok := ck.m.Router.Op(g.Act.Op)
	if !ok {
		return bad
	}
	rt, ok := manifest.OpVerb(op, ck.mail.verb)
	if !ok || slotOf(rt.Slot) != ck.slot {
		return bad
	}
	if r := mailFileRoute(g, op, rt, ck); r != nil {
		return r
	}
	class := manifest.OpClass(op)
	eff := make([]string, len(g.Cls.Eff))
	for i, x := range g.Cls.Eff {
		eff[i] = string(x)
	}
	if manifest.NotWeaker(class, g.Cls.Kind, eff, g.Cls.Crit) != nil {
		return bad
	}
	// The verb's own class: a write verb needs a write grant, and a destructive verb (imap.expunge) under a grant
	// without the destructive effect may remove drafts only, which the transport checks on the server.
	vc, _ := mailwire.ClassOf(ck.mail.verb)
	if vc.Kind == manifest.KindWrite && g.Cls.Kind != manifest.KindWrite {
		return bad
	}
	ck.mail.draftsOnly = vc.Critical() && !slices.Contains(eff, string(grant.EffectDestructive))
	write := class.Kind == manifest.KindWrite || g.Cls.Kind == manifest.KindWrite || !mailwire.IsRead(ck.mail.verb)
	if write && ck.rec.Ceiling.Access != brokerlocal.AccessReadWrite {
		return bad
	}
	limit, err := mailwire.ParseLimit(ck.rec.Config[mailwire.ConfigFolders])
	if err != nil {
		return refusedCode(8, grant.RefusalCeilingDenied)
	}
	for _, f := range mailwire.Folders(ck.mail.args) {
		if !limit.Allows(f) {
			return refusedCode(8, grant.RefusalCeilingDenied)
		}
	}
	if mailwire.IsSMTP(ck.mail.verb) {
		if _, ok := manifest.MailEndpoint(ck.rec, ck.slot, ck.mail.verb); !ok {
			return refusedCode(8, grant.RefusalFenceViolation)
		}
		if grant.IsUpload(g) {
			// The message streams: the envelope sender here, the header when its prefix arrives (executeMailUpload).
			if !mailwire.SenderAllowed(mailwire.Senders(ck.rec.Config), ck.mail.args.From) {
				return refusedCode(8, RefusalSenderNotAllowed)
			}
		} else if rule, ok := mailwire.CheckSubmitBody(body, ck.mail.args.From, mailwire.Senders(ck.rec.Config)); !ok {
			if rule == RefusalSenderNotAllowed {
				return refusedCode(8, RefusalSenderNotAllowed)
			}
			return bad
		}
	}
	ck.write = write
	ck.group = ck.m.Manifest.CallRateGroup(op, rt)
	return nil
}

// matchOwnerRoute is step 8 for an owner verb of the held mail view (32 Held mail): the connection is an intake
// connection that withholds mail, the slot has an IMAP endpoint, the grant's class is the verb's, and the folder
// lies inside the folder limit. No access or rate group applies: the view reads, and its decisions are the broker's.
func matchOwnerRoute(ck *checked) *refusal {
	bad := refusedCode(8, grant.RefusalRouteMismatch)
	verb := ck.mail.verb
	if !mailwire.IsOwnerVerb(verb) {
		return bad
	}
	if in, ok := mailwire.ParseIntake(ck.rec.Config); !ok || !in.Withholds() {
		return bad
	}
	if _, ok := manifest.MailEndpoint(ck.rec, ck.slot, verb); !ok {
		return refusedCode(8, grant.RefusalFenceViolation)
	}
	vc, _ := mailwire.ClassOf(verb)
	if ck.g.Cls.Kind != vc.Kind || len(ck.g.Cls.Eff) > 0 || ck.g.Cls.Crit {
		return bad
	}
	limit, err := mailwire.ParseLimit(ck.rec.Config[mailwire.ConfigFolders])
	if err != nil || !limit.Allows(ck.mail.args.Folder) {
		return refusedCode(8, grant.RefusalCeilingDenied)
	}
	ck.write = vc.Kind == manifest.KindWrite
	return nil
}

// RefusalSenderNotAllowed (step 8, REFUSED): a submission names a sender that is not the connection's own (config
// from, else login).
const RefusalSenderNotAllowed = "sender_not_allowed"

// executeMail runs a mail action that passed steps 1–9, then steps 12 and 13. The result JSON is the response body;
// the receipt's st is the SMTP reply code of a submission (0 for IMAP verbs, whose status is in the body, covered by
// respd).
func (e *Executor) executeMail(ctx context.Context, ck *checked, body []byte, frame *brokerv1.ExecResult, t0 time.Time) Result {
	if e.c.Mail == nil {
		frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError
		e.sign(ctx, frame, ck, t0, 0, nil, 0, ck.rec.Account)
		return Result{Frame: frame}
	}
	maxb := e.responseLimit(ck)
	resp, err := e.c.Mail.Exec(ctx, MailCall{Grant: ck.g, Record: ck.rec, Manifest: ck.m, Slot: ck.slot,
		Verb: ck.mail.verb, Args: ck.mail.args, Body: body, Write: ck.write, MaxResponseBytes: maxb, DraftsOnly: ck.mail.draftsOnly})
	if resp != nil {
		defer func() {
			for _, s := range resp.Injected {
				clear(s)
			}
		}()
	}
	if err != nil {
		var oe *OutboundError
		code, sent := grant.RefusalUpstreamError, true
		if errors.As(err, &oe) {
			code, sent = oe.Code, oe.Sent
		}
		switch {
		case !sent:
			// Nothing reached the server's mailbox: a refusal of the transport (fence, SSRF, a server it can't
			// reach, TLS, pin, sign-in, sessions) or a failure before the command.
			frame.Status, frame.Refusal = brokerv1.ExecResult_REFUSED, code
			if code == grant.RefusalUpstreamError {
				frame.Status = brokerv1.ExecResult_FAILED
			}
			if code == grant.RefusalEndpointUnreachable && oe != nil {
				// The connect failed, so no byte of the verb left: the signed refusal is the gateway's proof that
				// the grant ran nothing (06 Held requests), and the detail names the endpoint and how.
				frame.RefusalDetail = oe.Detail
			}
		case ck.write:
			frame.Status, frame.Refusal = brokerv1.ExecResult_UNKNOWN_OUTCOME, code
		default:
			frame.Status, frame.Refusal = brokerv1.ExecResult_FAILED, code
		}
		e.sign(ctx, frame, ck, t0, 0, nil, 0, ck.rec.Account)
		return Result{Frame: frame}
	}
	out, err := json.Marshal(resp.Result)
	if err != nil || int64(len(out)) > maxb {
		st := brokerv1.ExecResult_REFUSED
		if ck.write {
			st = brokerv1.ExecResult_UNKNOWN_OUTCOME
		}
		frame.Status, frame.Refusal = st, grant.RefusalResponseTooLarge
		e.sign(ctx, frame, ck, t0, uint(resp.Result.SMTP), nil, 0, ck.rec.Account)
		return Result{Frame: frame}
	}
	_, out, scrub := e.c.Scanner.Scan(resp.Injected, nil, out)
	frame.Status = brokerv1.ExecResult_OK
	frame.Mail = &brokerv1.MailResponse{Status: resp.Result.Status, Code: resp.Result.Code,
		SmtpCode: resp.Result.SMTP, BodySize: uint64(len(out))}
	e.sign(ctx, frame, ck, t0, uint(resp.Result.SMTP), out, uint(max(scrub, 0)), ck.rec.Account)
	return Result{Frame: frame, Body: out}
}
