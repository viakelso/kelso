package opruntime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// Mail verbs (ADR-0060). A mail connector's op code sends verbs with kit.Mail instead of HTTP requests; the runtime
// checks each against the op's manifest routes (kit.PrepareMail), signs a mail grant ({k: mail, op, slot, verb, rh})
// and sends an ExecRequest.mail. Everything else is as for HTTP: one grant per verb, the call's chain and decision,
// receipts, pacing; declared reads (kit.ReadOp of a mail read op) are mail grants of the read op; Plan records the
// first verb's request hash.
//
// A run of a mail write op sends each verb it declares at most once: a held one's statement allows one grant per
// verb (manifest.MailWrites), so mail.message.send's approval covers its submission and the append of its sent copy
// (and the imap.list that finds the sent folder), and nothing more. A verb the run sent already is refused before a
// grant is signed. A run whose last verb the server answered and that then fails (a NO to a move of a message that
// is gone, after the imap.list that found the trash folder) is logged as answered, with the verb's SMTP code (0 for IMAP, as the
// broker's receipt's st), so reconciliation matches the entry with the receipt (tlog CallEntry.Calls).

var (
	_ kit.Mailer = (*runCtx)(nil)
	_ kit.Mailer = (*planCtx)(nil)
	_ kit.Mailer = (*describeCtx)(nil)
	_ kit.Mailer = (*opReadCtx)(nil)
)

// Mail implements kit.Mailer for an executing call.
func (c *runCtx) Mail(req *kit.MailRequest) (answer *kit.MailResult, err error) {
	defer func() { c.noteStop(err) }()
	if err := c.noWrite(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.upAnswer = nil
	c.sent++
	n := c.sent
	c.mu.Unlock()
	if limit := c.requestCap(); n > limit {
		return nil, errRequestCap(c.op, limit)
	}
	p, err := kit.PrepareMail(c.op, c.m.Limits, req)
	if err != nil {
		return nil, err
	}
	if manifest.MailWrites(c.op) > 0 {
		c.mu.Lock()
		again := c.verbs[p.Verb]
		if c.verbs == nil {
			c.verbs = map[string]bool{}
		}
		c.verbs[p.Verb] = true
		c.mu.Unlock()
		if again {
			return nil, kelso.New(problem.Internal, "the op sends "+p.Verb+" twice; a mail write sends each verb once")
		}
	}
	execID := string(c.call.Call) + "." + strconv.Itoa(n)
	var waited time.Duration
	for attempt := 0; ; attempt++ {
		id := execID
		if attempt > 0 {
			id += "r" + strconv.Itoa(attempt)
		}
		res, notSent, err := c.sendMail(p, id)
		wait, again := c.pace(err, attempt, notSent, &waited, id)
		if !again {
			return res, err
		}
		t := time.NewTimer(wait)
		select {
		case <-c.Done():
			t.Stop()
			return nil, err
		case <-t.C:
		}
	}
}

// sendMail signs one mail grant for a prepared verb and sends it to the broker as exec id.
func (c *runCtx) sendMail(p *kit.PreparedMail, id string) (*kit.MailResult, bool, error) {
	identity := struct {
		Slot, Verb string
		RH         []byte
	}{p.Slot, p.Verb, p.RH}
	return journalSend(c, "mail", identity, func(request core.JournalRequest) (*kit.MailResult, bool, error) {
		if request.Phase != core.JournalFresh {
			return nil, false, core.ErrJournalChanged
		}
		return c.sendMailAction(p, id)
	}, nil)
}

func (c *runCtx) sendMailAction(p *kit.PreparedMail, id string) (*kit.MailResult, bool, error) {
	wsp := c.call.Descriptor.Workspace
	if err := c.useGrant(); err != nil {
		return nil, false, err
	}
	signed, gid, err := c.signAction(p.Slot, p.RH, func(a *grant.Action) { a.K, a.Verb = grant.ActionMail, p.Verb })
	if err != nil {
		return nil, false, err
	}
	now := c.rt.cfg.Clock.Now()
	hold := c.hold()
	ex := &brokerv1.ExecRequest{
		ExecId: id, Grant: signed, DeadlineUnixMs: now.Add(c.rt.cfg.Timeout + hold).UnixMilli(),
		HoldMs: uint32(hold.Milliseconds()), //nolint:gosec // G115: approvedHold
		Action: &brokerv1.ExecRequest_Mail{Mail: &brokerv1.MailRequest{
			Verb: p.Verb, Args: p.Args, BodySize: uint64(len(p.Body)), CredentialSlot: p.Slot,
		}},
	}
	ctx, cancel := context.WithTimeout(c, c.rt.cfg.Timeout+hold)
	defer cancel()
	if err := c.start(gid); err != nil {
		return nil, false, err
	}
	res, err := c.rt.cfg.Router.Execute(ctx, core.ExecRequest{Workspace: wsp, Broker: c.broker, Exec: ex, Body: p.Body})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			c.addGrant(gid)
			c.lastVerb(brokerv1.ExecResult_UNKNOWN_OUTCOME, 0)
			return nil, false, kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
		}
		c.unexecuted(true, nil, gid, nil)
		return nil, true, err
	}
	c.addGrant(gid)
	c.unexecuted(false, res.Result, gid, p.RH)
	r := res.Result
	if r == nil {
		c.lastVerb(brokerv1.ExecResult_UNKNOWN_OUTCOME, 0)
		return nil, false, kelso.New(problem.UnknownOutcome, "no result")
	}
	if len(r.GetReceipt()) > 0 {
		c.receipt(r, gid, p.RH)
	}
	c.lastVerb(r.GetStatus(), r.GetMail().GetSmtpCode())
	c.mu.Lock()
	c.earlier = c.wrote
	c.mu.Unlock()
	c.mailAnswered(p.Verb, r)
	out, err := mailResult(res)
	return out, false, c.hostsApp(err)
}

// mailAnswered notes a verb that may have changed something: the server answered it, and not with a NO. A verb that
// only reads (the imap.list that finds a folder) changes nothing.
func (c *runCtx) mailAnswered(verb string, r *brokerv1.ExecResult) {
	if r.GetStatus() != brokerv1.ExecResult_OK || mailwire.IsRead(verb) || r.GetMail().GetStatus() == mailwire.StatusNo {
		return
	}
	c.mu.Lock()
	c.wrote = true
	c.mu.Unlock()
}

// lastVerb records how the broker ended the last mail verb whose grant the run sent: the call's entry describes its
// last grant by it. The server answered the verb when the broker executed it (its receipt's outcome is ok, its st the
// SMTP code or 0): the entry's status is that answer's, as for HTTP, whatever op code makes of it. Otherwise the
// entry names the grant's outcome (last: refused, failed or unknown), even when op code went on and the call
// succeeded (a send whose sent copy the broker refused: the mail is sent, the append is not).
func (c *runCtx) lastVerb(st brokerv1.ExecResult_Status, smtp uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answered, c.last = st == brokerv1.ExecResult_OK, ""
	switch st {
	case brokerv1.ExecResult_OK:
		c.status = int(smtp)
	case brokerv1.ExecResult_REFUSED:
		c.last = "refused"
	case brokerv1.ExecResult_FAILED:
		c.last = "failed"
	default:
		c.last = "unknown"
	}
}

// mailResult turns a broker's answer to a mail verb into the op code's result, or the caller's error.
func mailResult(res core.ExecResult) (*kit.MailResult, error) {
	r := res.Result
	switch r.GetStatus() {
	case brokerv1.ExecResult_OK:
	case brokerv1.ExecResult_REFUSED:
		return nil, mailRefusal(r)
	case brokerv1.ExecResult_FAILED:
		return nil, &kelso.Error{Code: problem.Transient, Detail: "broker: request failed", Refusal: r.GetRefusal()}
	default:
		return nil, &kelso.Error{Code: problem.UnknownOutcome, Detail: "broker", Refusal: r.GetRefusal()}
	}
	m := r.GetMail()
	if m == nil || m.GetBodySize() != uint64(len(res.Body)) {
		return nil, kelso.New(problem.UnknownOutcome, "no mail result")
	}
	var out kit.MailResult
	if err := json.Unmarshal(res.Body, &out); err != nil || out.Status != m.GetStatus() {
		return nil, kelso.New(problem.UpstreamError, "the mail result is not the expected JSON")
	}
	return &out, nil
}

// Refusal codes of the broker's mail transport (broker/internal/mail), mapped to fixed caller errors.
var mailRefusals = map[string]string{
	"tls_required":       "the mail server did not offer the TLS this connection requires",
	"tls_pin_mismatch":   "the mail server's certificate does not match the connection's pin",
	"sender_not_allowed": "the message names a sender that is not this connection's own address",
	"auth_failed":        "the mail server refused the connection's sign-in",
}

func mailRefusal(r *brokerv1.ExecResult) error {
	if r.GetRefusal() == grant.RefusalEndpointUnreachable {
		// The broker couldn't connect to the server, so nothing was sent: the detail names the endpoint and how
		// (grant.RefusalDetail), never the login or the password.
		detail := "Nothing was sent: the broker could not connect to the mail server"
		if d := grant.RefusalDetail(r.GetRefusal(), r.GetRefusalDetail()); d != "" {
			detail = "Nothing was sent: the broker could not reach " + d
		}
		return &kelso.Error{Code: problem.BrokerRefused, Detail: detail, Refusal: r.GetRefusal()}
	}
	if d, ok := mailRefusals[r.GetRefusal()]; ok {
		code := problem.BrokerRefused
		if r.GetRefusal() == "sender_not_allowed" {
			code = problem.InvalidInput
		}
		return &kelso.Error{Code: code, Detail: d, Refusal: r.GetRefusal()}
	}
	return refusalOf(r)
}

// Mail implements kit.Mailer for Plan: it records the verb's request hash and stops, as DoRaw does.
func (c *planCtx) Mail(req *kit.MailRequest) (*kit.MailResult, error) {
	if c.rh != nil || c.err != nil {
		return nil, errPlanned
	}
	p, err := kit.PrepareMail(c.op, c.m.Limits, req)
	if err != nil {
		c.err = ErrorFor(err)
		return nil, c.err
	}
	c.rh = p.RH
	return nil, errPlanned
}

// Mail implements kit.Mailer for Describe and Preview: they send nothing of the op's own (a preview reads with
// kit.ReadOp).
func (c *describeCtx) Mail(*kit.MailRequest) (*kit.MailResult, error) {
	return nil, kelso.New(problem.TargetUnresolved, "a lookup before the policy decision")
}

// Mail implements kit.Mailer for a declared op read: the verb is a declared read of the read op.
func (c *opReadCtx) Mail(req *kit.MailRequest) (*kit.MailResult, error) {
	return c.rd.readMail(c.Context, c.ro, req)
}

// readMail sends one verb of a declared read op (kit.ReadOp of a mail read op): within the read limits, a read verb
// of the read op's routes, under a read grant of the read op, audited as every declared read is.
func (rd *reader) readMail(ctx context.Context, ro manifest.Op, req *kit.MailRequest) (*kit.MailResult, error) {
	rd.mu.Lock()
	rd.n++
	n := rd.n
	rd.mu.Unlock()
	if n > MaxReadsPerRun {
		return nil, rd.refuse(ctx, &ro, reasonLimit, kelso.New(problem.LimitExceeded, "declared reads per op run"))
	}
	key := string(rd.p.Workspace) + "\x00" + string(rd.conn.Ref.ID) + "\x00" + string(rd.p.Root())
	if ok, wait, logIt := rd.rt.limits.allow(key, rd.rt.cfg.Clock.Now()); !ok {
		err := &kelso.Error{Code: problem.RateLimited, Detail: "declared reads", RetryAfter: wait}
		if !logIt {
			rd.failedWith(&ro, layers[reasonRate], err)
			return nil, err
		}
		return nil, rd.refuse(ctx, &ro, reasonRate, err)
	}
	p, err := kit.PrepareMail(ro, rd.m.Limits, req)
	if err != nil || ro.Kind != manifest.KindRead {
		return nil, rd.refuse(ctx, &ro, reasonRoute, kelso.New(problem.Internal, "declared read outside the read op's routes"))
	}
	cfg := rd.rt.cfg
	wsp := rd.p.Workspace
	fail := func(err error) (*kit.MailResult, error) { rd.failedWith(&ro, brokerLayer(err), err); return nil, err }
	brk := rd.broker
	if brk == "" {
		if brk, err = cfg.Router.Pick(ctx, wsp, rd.conn.Ref.ID); err != nil {
			return fail(err)
		}
	}
	signer, err := cfg.Signer.GrantSigner(ctx, wsp, rd.p)
	if err != nil {
		return fail(kelso.Wrap(problem.Internal, err, ""))
	}
	chain, err := grantChain(rd.p.Chain)
	if err != nil {
		return fail(err)
	}
	gid := make([]byte, 16)
	if _, err := rand.Read(gid); err != nil {
		return fail(kelso.Wrap(problem.Internal, err, "gid"))
	}
	now := cfg.Clock.Now()
	g := grant.Grant{
		V: grant.Version, Iss: cfg.Issuer, Aud: string(brk), Wsp: string(wsp), Gid: gid,
		Iat: uint64(now.Unix()), Exp: uint64(now.Add(GrantLifetime).Unix()), //nolint:gosec // times after 1970
		Call: string(rd.call), Con: string(rd.conn.Ref.ID),
		Act:   grant.Action{K: grant.ActionMail, Op: manifest.OpRef(ro), Slot: p.Slot, Verb: p.Verb, RH: p.RH},
		Cls:   grant.Class{Kind: manifest.KindRead, Eff: []grant.Effect{}, Crit: false},
		Chain: chain,
		Dec:   grant.Decision{Out: string(core.OutcomeAllow), PV: make([]byte, 32), Rules: []string{"kelso.read." + rd.purpose}},
	}
	if err := rd.rt.name(&g.Act, rd.m, rd.p, wsp, brk); err != nil {
		return fail(err)
	}
	signed, err := grant.Sign(ctx, signer, g)
	if err != nil {
		return nil, rd.notSigned(ro, err)
	}
	ex := &brokerv1.ExecRequest{
		ExecId: string(rd.call) + ".r" + hex.EncodeToString(gid[:6]), Grant: signed,
		DeadlineUnixMs: now.Add(cfg.Timeout).UnixMilli(),
		Action: &brokerv1.ExecRequest_Mail{Mail: &brokerv1.MailRequest{Verb: p.Verb, Args: p.Args,
			CredentialSlot: p.Slot}},
	}
	xctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	xreq := core.ExecRequest{Workspace: wsp, Broker: brk, Exec: ex}
	res, err := cfg.Router.Execute(xctx, xreq)
	cancel()
	out := readOutcome{broker: brk, gid: gid, consumer: g.Act.Consumer, slots: answerSlots(xreq, res.Result)}
	var mr *kit.MailResult
	switch {
	case err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)):
		out.status, err = "unknown", kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
	case err != nil:
		out.gid = nil
	case res.Result == nil:
		out.status, err = "unknown", kelso.New(problem.UnknownOutcome, "no result")
	default:
		r := res.Result
		if len(r.GetReceipt()) > 0 {
			sum := sha256.Sum256(r.GetReceipt())
			out.receipt = sum[:]
			out.openings = audit.Openings(r)
			rd.rt.verifyReceipt(ctx, wsp, brk, rd.call, r, gid, p.RH)
		}
		out.refusal = r.GetRefusal()
		mr, err = mailResult(res)
		err = rd.rt.hostsApp(ctx, wsp, rd.conn.Ref.ID, err)
		switch {
		case err == nil:
			out.status = "ok"
		case r.GetStatus() == brokerv1.ExecResult_REFUSED || r.GetStatus() == brokerv1.ExecResult_FAILED:
			out.status = "failed"
			if r.GetRefusal() == grant.RefusalRouteMismatch {
				err = readRouteRefused(manifest.OpRef(ro), rd.m, res.Manifests)
			}
		default:
			out.status = "unknown"
		}
	}
	if aerr := rd.audit(ctx, ro, out, err); aerr != nil {
		return fail(&kelso.Error{Code: problem.Internal, Call: string(rd.call), Err: aerr})
	}
	if err != nil {
		return fail(err)
	}
	if mr.Status != kit.MailOK {
		rd.record(&readFailure{op: manifest.OpRef(ro), layer: "the mail server (" + mr.Status + ")", answered: true})
	}
	return mr, nil
}
