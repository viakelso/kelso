package opruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strconv"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// Mail attachments (32 Attachments; 25 Files). A mail download op (transfer: {download: mime_part}) runs its
// metadata step as declared reads and then kit.MailDownload with the imap.fetch_part of the part: the file step is
// a mail grant of the download op with xfer mime_part and lim.maxb, and everything else (deliver modes, handles,
// inline text, screening, the files policy, the approval's n) is Download's. The broker decodes the part from its
// transfer encoding while it streams it, so only the cap bounds it: the metadata gives no exact size (Size -1).
//
// The bound fields of a mail part are the message ref (id: "<folder>/<uidvalidity>/<uid>") and the part's section
// number (part), named by op.Bind as an http download op names its route's path parameters.

var (
	_ kit.MailDownloader = (*runCtx)(nil)
	_ kit.MailDownloader = (*fileDescribeCtx)(nil)
)

// mailBound are the bound fields of a fetch_part's arguments among op.Bind.
func mailBound(bind []string, args *mailwire.Args) map[string]string {
	vals := map[string]string{"part": args.Part}
	if len(args.UIDs) == 1 {
		vals["id"] = args.Folder + "/" + strconv.FormatUint(uint64(args.UIDValidity), 10) + "/" +
			strconv.FormatUint(uint64(args.UIDs[0]), 10)
	}
	return boundParams(bind, vals)
}

// prepareMailPart checks req against a mail download op: its file route, the verb imap.fetch_part of one message.
func prepareMailPart(op manifest.Op, lim *manifest.Limits, req *kit.MailRequest) (*kit.PreparedMail, error) {
	if !manifest.IsMailDownload(op) || req == nil || req.Verb != mailwire.VerbFetchPart || len(req.Args.UIDs) != 1 {
		return nil, kelso.New(problem.Internal, "kit.MailDownload outside a mail download op's file route")
	}
	p, err := kit.PrepareMail(op, lim, req)
	if err != nil {
		return nil, err
	}
	if !p.Route.File {
		return nil, kelso.New(problem.Internal, "kit.MailDownload with a verb that is not the op's file route")
	}
	return p, nil
}

// MailDownload implements kit.MailDownloader for the Ctx of Run.
func (c *runCtx) MailDownload(req *kit.MailRequest, meta kit.FileMeta) (*kit.Delivery, error) {
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	p, err := prepareMailPart(c.op, c.m.Limits, req)
	if err != nil {
		return nil, err
	}
	return c.download(&fileRequest{mail: p}, meta, mailBound(c.op.Bind, &req.Args))
}

// MailDownload implements kit.MailDownloader for Describe: it records the metadata and the bound fields.
func (c *fileDescribeCtx) MailDownload(req *kit.MailRequest, meta kit.FileMeta) (*kit.Delivery, error) {
	if c.got.done {
		return nil, kelso.New(problem.Internal, "kit.MailDownload called twice in one op run")
	}
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	if _, err := prepareMailPart(c.op, c.m.Limits, req); err != nil {
		return nil, err
	}
	c.got.meta, c.got.bind, c.got.done = meta, mailBound(c.op.Bind, &req.Args), true
	return &kit.Delivery{Result: kit.FileResult{File: meta.Info(), Content: kit.FileContent{Deliver: kit.DeliverMetadata}}}, nil
}

var (
	_ kit.MailUploader = (*runCtx)(nil)
	_ kit.MailUploader = (*planCtx)(nil)
	_ kit.MailUploader = (*describeCtx)(nil)
)

// mailUploadSpec checks a mail upload against the op (kit.PrepareMailUpload) and builds its grant's up and rh for
// the step's files (uploadParts): every file is a base64_mime part.
func mailUploadSpec(m *manifest.Manifest, op manifest.Op, req *kit.MailRequest, body kit.UploadBody,
	files []*core.StageFacts) (*kit.PreparedMail, grant.Upload, []byte, error) {
	p, err := kit.PrepareMailUpload(op, m.Limits, req, body)
	if err != nil {
		return nil, grant.Upload{}, nil, err
	}
	if len(files) == 0 || len(files) != len(body.Files) {
		return nil, grant.Upload{}, nil, kelso.New(problem.Internal, "kit.MailUpload without the call's files")
	}
	var up grant.Upload
	for i, f := range files {
		fh, err := hex.DecodeString(f.SHA256)
		if err != nil || len(fh) != 32 || f.Size < 0 || body.Files[i].Encoding != grant.EncBase64MIME {
			return nil, grant.Upload{}, nil, kelso.New(problem.Internal, "stage facts")
		}
		if i == 0 {
			up = grant.NewUpload(string(f.ID), fh, uint64(f.Size), body.Prefix, body.Suffix)
			up.Enc = grant.EncBase64MIME
			continue
		}
		gh := sha256.Sum256(body.Files[i].Gap)
		up.More = append(up.More, grant.UploadPart{GH: gh[:], GSz: uint64(len(body.Files[i].Gap)), Stg: string(f.ID),
			FH: fh, FSz: uint64(f.Size), Enc: grant.EncBase64MIME})
	}
	rh, err := grant.MailUploadRequestHash(p.Verb, p.Args, up)
	if err != nil {
		return nil, grant.Upload{}, nil, kelso.Wrap(problem.Internal, err, "request hash")
	}
	p.RH = rh
	return p, up, rh, nil
}

// MailUpload implements kit.MailUploader for Run: one mail grant with xfer upload and up per verb, the message
// streamed as prefix ‖ each staged file (its gap before it) ‖ suffix under request-side credit, the staged bytes
// re-hashed on the way (the stage's reader fails before their end when anything changed) and checked again by the
// broker before the end of the APPEND literal or the DATA. A mail write sends each verb once (Mail); the same
// staged files go within each verb that carries the message (the submission and its sent copy).
func (c *runCtx) MailUpload(req *kit.MailRequest, body kit.UploadBody) (answer *kit.MailResult, err error) {
	defer func() { c.noteStop(err) }()
	if err := c.noWrite(); err != nil {
		return nil, err
	}
	u := c.rt.cfg.Uploads
	d := c.call.Descriptor
	staged := d.File.Staged()
	if u == nil || len(staged) == 0 || d.File.Direction != core.FileUpload {
		return nil, kit.ErrNoUploader
	}
	if err := c.checkStages(staged); err != nil {
		return nil, err
	}
	files, err := uploadParts(body, staged)
	if err != nil {
		return nil, err
	}
	p, up, rh, err := mailUploadSpec(c.m, c.op, req, body, files)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.upAnswer = nil
	c.sent++
	n := c.sent
	again := c.verbs[p.Verb]
	if c.verbs == nil {
		c.verbs = map[string]bool{}
	}
	c.verbs[p.Verb] = true
	var bind []*core.StageFacts
	if c.sentStages == nil {
		c.sentStages = map[core.StageID]bool{}
	}
	for _, f := range files {
		if !c.sentStages[f.ID] {
			bind = append(bind, f)
		}
		c.sentStages[f.ID] = true
	}
	c.mu.Unlock()
	if again {
		return nil, kelso.New(problem.Internal, "the op sends "+p.Verb+" twice; a mail write sends each verb once")
	}
	if limit := c.requestCap(); n > limit {
		return nil, errRequestCap(c.op, limit)
	}
	wsp := d.Workspace
	if v, ok := u.Router.FileProtocol(wsp, c.broker); !ok || v < grant.MailFilesProtocol {
		return nil, kelso.New(problem.BrokerUpgradeNeeded, "the connection's broker sends no mail attachments")
	}
	host, err := c.mailUploadHost(p.Slot, p.Verb)
	if err != nil {
		return nil, err
	}
	for _, f := range bind {
		if err := u.Stages.Bind(c, wsp, f.ID, c.call.Call, c.rt.cfg.Clock.Now()); err != nil {
			return nil, err
		}
	}
	if err := c.useGrant(); err != nil {
		return nil, err
	}
	signed, gid, err := c.signAction(p.Slot, rh, func(a *grant.Action) {
		a.K, a.Verb, a.Xfer, a.Up = grant.ActionMail, p.Verb, grant.XferUpload, &up
	})
	if err != nil {
		return nil, err
	}
	readers := []io.Reader{bytes.NewReader(body.Prefix)}
	for i, f := range files {
		r, err := u.Stages.Open(c, wsp, f.ID, c.call.Call)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		if i > 0 {
			readers = append(readers, bytes.NewReader(body.Files[i].Gap))
		}
		readers = append(readers, r)
	}
	readers = append(readers, bytes.NewReader(body.Suffix))
	now := c.rt.cfg.Clock.Now()
	hold := c.hold()
	ex := &brokerv1.ExecRequest{
		ExecId: string(c.call.Call) + "." + strconv.Itoa(n), Grant: signed,
		DeadlineUnixMs: now.Add(UploadTimeout + hold).UnixMilli(),
		HoldMs:         uint32(hold.Milliseconds()), //nolint:gosec // G115: approvedHold
		Action: &brokerv1.ExecRequest_Mail{Mail: &brokerv1.MailRequest{Verb: p.Verb, Args: p.Args,
			BodySize: up.BodySize(), CredentialSlot: p.Slot}},
	}
	ctx, cancel := context.WithTimeout(c, UploadTimeout+hold)
	defer cancel()
	if err := c.start(gid); err != nil {
		return nil, err
	}
	res, err := u.Router.ExecuteUpload(ctx, core.ExecRequest{Workspace: wsp, Broker: c.broker, Exec: ex},
		io.MultiReader(readers...))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			c.addUploadStep(gid, host)
			c.lastVerb(brokerv1.ExecResult_UNKNOWN_OUTCOME, 0)
			return nil, kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
		}
		c.unexecuted(true, nil, gid, nil)
		return nil, err
	}
	c.addUploadStep(gid, host)
	c.unexecuted(false, res.Result, gid, rh)
	r := res.Result
	if r == nil {
		c.lastVerb(brokerv1.ExecResult_UNKNOWN_OUTCOME, 0)
		return nil, kelso.New(problem.UnknownOutcome, "no result")
	}
	if len(r.GetReceipt()) > 0 {
		c.receipt(r, gid, rh)
	}
	c.lastVerb(r.GetStatus(), r.GetMail().GetSmtpCode())
	if r.GetStatus() == brokerv1.ExecResult_FAILED && r.GetRefusal() == grant.RefusalUploadMismatch {
		return nil, &kelso.Error{Code: problem.FileChanged, Refusal: grant.RefusalUploadMismatch,
			Detail: "the staged bytes did not match the approved file; nothing was sent or saved"}
	}
	c.mailAnswered(p.Verb, r)
	out, err := mailResult(res)
	return out, c.hostsApp(err)
}

// MailUpload implements kit.MailUploader for Plan: it records the step's request hash and stops, as Mail does.
func (c *planCtx) MailUpload(req *kit.MailRequest, body kit.UploadBody) (*kit.MailResult, error) {
	if c.rh != nil || c.err != nil {
		return nil, errPlanned
	}
	files, err := uploadParts(body, stagesIn(c))
	if err == nil {
		_, _, c.rh, err = mailUploadSpec(c.m, c.op, req, body, files)
	}
	if err != nil {
		c.rh, c.err = nil, ErrorFor(err)
		return nil, c.err
	}
	return nil, errPlanned
}

// MailUpload implements kit.MailUploader: nothing is sent outside Run.
func (c *describeCtx) MailUpload(*kit.MailRequest, kit.UploadBody) (*kit.MailResult, error) {
	return nil, kit.ErrNoUploader
}

// mailUploadHost is the host the broker's receipt names for a mail upload step (manifest.MailReceiptHost): the
// slot's submission endpoint for smtp.submit, its IMAP endpoint for every other verb, from the connection's fence.
// A connection without that endpoint (no smtp_host, an optional field) is refused as the broker refuses the verb
// (fence_violation), before anything is bound or signed.
func (c *runCtx) mailUploadHost(slot, verb string) (string, error) {
	fence, err := manifest.ResolveFence(*c.m, c.conn.Config)
	if err != nil {
		return "", kelso.Wrap(problem.Internal, err, "the connection's fence")
	}
	e, ok := manifest.MailEndpoint(brokerlocal.ConnectionRecord{Fence: fence}, slot, verb)
	if !ok {
		return "", &kelso.Error{Code: problem.BrokerRefused, Refusal: grant.RefusalFenceViolation,
			Detail: "Nothing was sent: the connection has no mail server for " + verb}
	}
	return manifest.MailReceiptHost(e), nil
}
