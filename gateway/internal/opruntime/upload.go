package opruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// File uploads (UP; docs/design/25-files.md, Uploads). An upload op names a stage in its input (kit.FileField).
// Describe resolves it to the stage's facts for the chain (and DPoP key) that staged it and puts them in the
// descriptor, so the decision and the card see kelso's facts, never the caller's claims. The pipeline fills the
// stage's SHA-256 into the input (FillStageSHA) before the descriptor hash and binds the stage to the call. Run's
// kit.Upload signs one xfer "upload" grant whose up names the stage, its hash and size and the envelope's digests,
// and streams prefix ‖ staged bytes ‖ suffix to the broker under request-side credit; the stage's reader re-hashes
// the bytes and fails before their end if anything changed, and the broker checks them again before it lets the
// end of the body reach the service.

// UploadRouter sends upload steps (*tunnelhub.Hub).
type UploadRouter interface {
	ExecuteUpload(ctx context.Context, req core.ExecRequest, body io.Reader) (core.ExecResult, error)
	FileProtocol(wsp core.WorkspaceID, brk core.BrokerID) (uint32, bool)
}

// Uploads wires uploads into the runtime. All fields are required.
type Uploads struct {
	Stages core.FileStages
	// JKT is the DPoP key a principal's requests are bound to ("" when not DPoP-bound; files.Handles.JKT).
	JKT    func(ctx context.Context, p core.Principal) (string, error)
	Router UploadRouter
}

// uploadInput is the common field of upload ops: file (kit.FileField) or files (kit.FilesField).
type uploadInput struct {
	File  *kit.StageRef  `json:"file"`
	Files []kit.StageRef `json:"files"`
}

// stageRefsOf returns the staged files an upload op's input names, in order: its file, or each of its files. A
// stage named twice is refused.
func stageRefsOf(input json.RawMessage) ([]kit.StageRef, error) {
	var in uploadInput
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, kelso.New(problem.InvalidInput, "file: a staged file is required ({\"stage\": \"stg_…\"})")
	}
	var refs []kit.StageRef
	switch {
	case in.File != nil && len(in.Files) > 0:
		return nil, kelso.New(problem.InvalidInput, "file and files: name the staged files in one of them")
	case in.File != nil:
		refs = []kit.StageRef{*in.File}
	default:
		refs = in.Files
	}
	if len(refs) == 0 {
		return nil, kelso.New(problem.InvalidInput, "file: a staged file is required ({\"stage\": \"stg_…\"})")
	}
	seen := map[string]bool{}
	for _, r := range refs {
		if r.Stage == "" {
			return nil, kelso.New(problem.InvalidInput, "file: a staged file is required ({\"stage\": \"stg_…\"})")
		}
		if seen[r.Stage] {
			return nil, kelso.New(problem.InvalidInput, "files: "+r.Stage+" is named twice")
		}
		seen[r.Stage] = true
	}
	return refs, nil
}

// describeUpload fills an upload op's descriptor from its stage. A stage of another chain, expired or unknown is
// not_found; one bound to another call is a conflict; a sha256 in the input that isn't the stage's is
// invalid_input.
func (r *Runtime) describeUpload(ctx context.Context, p core.Principal, e catalog.Entry, input json.RawMessage, d *core.Descriptor) error {
	if !manifest.IsUpload(e.Op) {
		return nil
	}
	u := r.cfg.Uploads
	if u == nil || u.Stages == nil || u.JKT == nil || u.Router == nil {
		return kelso.New(problem.BrokerUpgradeNeeded, "this gateway runs no file uploads")
	}
	refs, err := stageRefsOf(input)
	if err != nil {
		return err
	}
	jkt, err := u.JKT(ctx, p)
	if err != nil {
		return err
	}
	call, _ := core.CallOf(ctx)
	var facts []*core.StageFacts
	for _, ref := range refs {
		f, err := u.Stages.Facts(ctx, p.Workspace, core.StageID(ref.Stage), p.Chain, jkt, call)
		if err != nil {
			return err
		}
		if ref.SHA256 != "" && !strings.EqualFold(ref.SHA256, f.SHA256) {
			return kelso.New(problem.InvalidInput, "file.sha256 is not the staged file's ("+ref.Stage+")")
		}
		if max := e.Manifest.FileMaxUploadBytes(); f.Size > max {
			return kelso.New(problem.FileTooLarge, "the file "+ref.Stage+" is larger than the connector's upload limit of "+
				strconv.FormatInt(max, 10)+" bytes")
		}
		if err := uploadCeiling(d.Connection, e.Op.ID, f.Size); err != nil {
			return err
		}
		facts = append(facts, &f)
	}
	ref2 := *d.Op
	ref2.Transfer = core.TransferUpload
	d.Op = &ref2
	d.File = uploadDescriptor(facts)
	return nil
}

// uploadDescriptor is the file part of an upload's descriptor: one file's facts, or for several the first and the
// others (More) with the class, size and findings of them all (binary when any is, the total size, every kind once)
// and unscanned when any is.
func uploadDescriptor(facts []*core.StageFacts) *core.FileDescriptor {
	f := facts[0]
	var size int64
	class := core.FileClassText
	unscanned := ""
	seen := map[string]bool{}
	var findings []string
	for _, x := range facts {
		size += x.Size
		if x.Class != core.FileClassText {
			class = x.Class
		}
		if unscanned == "" {
			unscanned = x.Unscanned
		}
		for _, fi := range x.Findings {
			k := fi.Kind
			if fi.Label != "" {
				k += ":" + fi.Label
			}
			if !seen[k] {
				seen[k] = true
				findings = append(findings, k)
			}
		}
	}
	fd := &core.FileDescriptor{Direction: core.FileUpload, Class: string(class), Size: &size, Type: f.Type,
		Name: f.Name, Unscanned: unscanned, Findings: findings, Stage: f, More: facts[1:]}
	if len(facts) > 1 {
		fd.Type, fd.Name = "", strconv.Itoa(len(facts))+" files"
	} else {
		fd.More = nil
	}
	return fd
}

// uploadCeiling refuses an upload the connection's broker ceiling can't run, as the broker would at step 6, before any
// decision: no approval is asked for a call that can only fail (25 Staging: "the broker's ceiling [is] checked when a
// call names the stage, before any decision"). A ceiling the gateway doesn't know (stored before the files field) is
// left to the broker.
func uploadCeiling(con core.ConnectionRef, op string, size int64) error {
	c := con.Ceiling
	if c == nil {
		return nil
	}
	var why string
	switch {
	case c.Files != brokerlocal.TierAllow:
		why = "ceiling.files is " + c.Files + ", and uploads need allow"
	case !brokerlocal.OpsAllow(c.Ops, op):
		why = "ceiling.ops doesn't include " + op
	case c.MaxFileBytes != nil && size >= 0 && uint64(size) > *c.MaxFileBytes:
		why = "the file is larger than ceiling.max_file_bytes (" + strconv.FormatUint(*c.MaxFileBytes, 10) + " bytes)"
	default:
		return nil
	}
	return &kelso.Error{Code: problem.BrokerRefused, Refusal: grant.RefusalCeilingDenied,
		Detail: "ceiling_denied: the broker's ceiling for this connection doesn't allow this upload: " + why +
			"; the broker host's operator widens it with kelso-broker ceiling apply --connection " + string(con.ID)}
}

// FillStageSHA returns input with the staged files' sha256 set from the stages (lower-case hex), in order: file's,
// or each of files'. The descriptor hash, the approval's bind and the audit then name the staged bytes, not only
// the stage ids.
func FillStageSHA(input json.RawMessage, facts []*core.StageFacts) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	var refs []any
	if f, ok := m["file"].(map[string]any); ok {
		refs = []any{f}
	} else {
		refs, _ = m["files"].([]any)
	}
	if len(refs) != len(facts) || len(refs) == 0 {
		return nil, kelso.New(problem.InvalidInput, "file")
	}
	for i, r := range refs {
		f, ok := r.(map[string]any)
		if !ok || f["stage"] != string(facts[i].ID) {
			return nil, kelso.New(problem.InvalidInput, "file")
		}
		f["sha256"] = strings.ToLower(facts[i].SHA256)
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "input")
	}
	return out, nil
}

// stageCtxKey keys an upload's stage facts in a context (Plan and Preview).
type stageCtxKey struct{}

// WithStages returns ctx carrying an upload's staged files' facts for Plan and Preview.
func WithStages(ctx context.Context, f []*core.StageFacts) context.Context {
	if len(f) == 0 {
		return ctx
	}
	return context.WithValue(ctx, stageCtxKey{}, f)
}

func stageInfos(fs []*core.StageFacts) ([]kit.StageInfo, error) {
	if len(fs) == 0 {
		return nil, kit.ErrNoUploader
	}
	out := make([]kit.StageInfo, len(fs))
	for i, f := range fs {
		out[i] = kit.StageInfo{ID: string(f.ID), Name: f.Name, Size: f.Size, Type: f.Type, SHA256: f.SHA256}
	}
	return out, nil
}

func stagesIn(ctx context.Context) []*core.StageFacts {
	f, _ := ctx.Value(stageCtxKey{}).([]*core.StageFacts)
	return f
}

// Stages implements kit.Uploader for Describe, Preview and Plan: the facts the pipeline put in ctx.
func (c *describeCtx) Stages() ([]kit.StageInfo, error) { return stageInfos(stagesIn(c)) }

// Upload implements kit.Uploader: nothing is sent outside Run.
func (c *describeCtx) Upload(*kit.Request, kit.UploadBody) (*kit.Response, error) {
	return nil, kit.ErrNoUploader
}

// uploadParts resolves an upload step's files (UploadBody.Files, or the call's one file) to the call's stages.
func uploadParts(body kit.UploadBody, staged []*core.StageFacts) ([]*core.StageFacts, error) {
	if len(body.Files) == 0 {
		if len(staged) != 1 {
			return nil, kelso.New(problem.Internal, "kit.Upload without Files on a call of several files")
		}
		return staged, nil
	}
	if body.Encoding != "" {
		return nil, kelso.New(problem.Internal, "kit.Upload with Files and a body Encoding")
	}
	out := make([]*core.StageFacts, 0, len(body.Files))
	for _, p := range body.Files {
		var f *core.StageFacts
		for _, x := range staged {
			if string(x.ID) == p.Stage {
				f = x
			}
		}
		if f == nil {
			return nil, kelso.New(problem.Internal, "kit.Upload of a stage that is not the call's")
		}
		out = append(out, f)
	}
	return out, nil
}

// uploadSpec checks an upload step's request and builds its grant's up, its target URL and its rh, for the step's
// files (uploadParts).
func uploadSpec(m *manifest.Manifest, op manifest.Op, config map[string]string, req *kit.Request, body kit.UploadBody,
	files []*core.StageFacts) (*kit.Prepared, string, grant.Upload, []byte, error) {
	if len(files) == 0 {
		return nil, "", grant.Upload{}, nil, kit.ErrNoUploader
	}
	p, target, err := prepare(m, op, config, req)
	if err != nil {
		return nil, "", grant.Upload{}, nil, err
	}
	if !p.Route.Upload {
		return nil, "", grant.Upload{}, nil, kelso.New(problem.Internal, "kit.Upload with a request that is not the op's upload route")
	}
	ctype := body.ContentType
	if ctype == "" {
		ctype = files[0].Type
	}
	if ctype == "" || strings.ContainsAny(ctype, "\r\n\x00") || len(ctype) > 256 {
		return nil, "", grant.Upload{}, nil, kelso.New(problem.Internal, "upload content type")
	}
	p.Header.Set("Content-Type", ctype)
	encs := []string{body.Encoding}
	if len(body.Files) > 0 {
		encs = encs[:0]
		for _, f := range body.Files {
			encs = append(encs, f.Encoding)
		}
	}
	var up grant.Upload
	for i, f := range files {
		fh, err := hex.DecodeString(f.SHA256)
		if err != nil || len(fh) != 32 || f.Size < 0 {
			return nil, "", grant.Upload{}, nil, kelso.New(problem.Internal, "stage facts")
		}
		if !grant.ValidEnc(encs[i]) {
			return nil, "", grant.Upload{}, nil, kelso.New(problem.Internal, "upload encoding")
		}
		if i == 0 {
			up = grant.NewUpload(string(f.ID), fh, uint64(f.Size), body.Prefix, body.Suffix)
			up.Enc = encs[0]
			continue
		}
		gh := sha256.Sum256(body.Files[i].Gap)
		up.More = append(up.More, grant.UploadPart{GH: gh[:], GSz: uint64(len(body.Files[i].Gap)), Stg: string(f.ID),
			FH: fh, FSz: uint64(f.Size), Enc: encs[i]})
	}
	rh, err := grant.UploadRequestHash(p.Method, target, p.Header, up)
	if err != nil {
		return nil, "", grant.Upload{}, nil, kelso.Wrap(problem.Internal, err, "request hash")
	}
	return p, target, up, rh, nil
}

// Upload implements kit.Uploader for Plan: it records the upload step as the plan's request and stops.
func (c *planCtx) Upload(req *kit.Request, body kit.UploadBody) (*kit.Response, error) {
	if c.rh != nil || c.err != nil {
		return nil, errPlanned
	}
	files, err := uploadParts(body, stagesIn(c))
	if err == nil {
		_, _, _, c.rh, err = uploadSpec(c.m, c.op, c.config, req, body, files)
	}
	if err != nil {
		c.rh, c.err = nil, ErrorFor(err)
		return nil, c.err
	}
	c.reqs = append(c.reqs, *req)
	return nil, errPlanned
}

// Stages implements kit.Uploader for Run: the descriptor's staged files.
func (c *runCtx) Stages() ([]kit.StageInfo, error) {
	return stageInfos(c.call.Descriptor.File.Staged())
}

// checkStages checks that the stages the decision saw are the input's: the input's sha256s are in the descriptor
// hash the approver approved.
func (c *runCtx) checkStages(staged []*core.StageFacts) error {
	refs, err := stageRefsOf(c.call.Input)
	if err != nil || len(refs) != len(staged) {
		return kelso.New(problem.FileChanged, "the staged files are not the ones the call was decided on")
	}
	for i, f := range staged {
		if refs[i].Stage != string(f.ID) || !strings.EqualFold(refs[i].SHA256, f.SHA256) {
			return kelso.New(problem.FileChanged, "the staged file is not the one the call was decided on")
		}
	}
	return nil
}

// Upload implements kit.Uploader for Run (see the comment at the top of this file). An op of several files sends
// them in one step or over several; each staged file at most once per call.
func (c *runCtx) Upload(req *kit.Request, body kit.UploadBody) (answer *kit.Response, err error) {
	defer func() { c.noteStop(err) }()
	if err := c.noWrite(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.upAnswer = nil // a refusal is read from this step's answer only, never an earlier one's (uploadRefusal)
	c.mu.Unlock()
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
	c.mu.Lock()
	c.sent++
	n := c.sent
	again := false
	if c.sentStages == nil {
		c.sentStages = map[core.StageID]bool{}
	}
	for _, f := range files {
		again = again || c.sentStages[f.ID]
		c.sentStages[f.ID] = true
	}
	c.mu.Unlock()
	if again {
		return nil, kelso.New(problem.Internal, "kit.Upload sent a staged file twice in one op run")
	}
	if limit := c.requestCap(); n > limit {
		return nil, errRequestCap(c.op, limit)
	}
	p, target, up, rh, err := uploadSpec(c.m, c.op, c.conn.Config, req, body, files)
	if err != nil {
		return nil, err
	}
	wsp := d.Workspace
	need := uint32(grant.UploadProtocol)
	switch {
	case len(up.More) > 0:
		need = grant.UploadFilesProtocol
	case up.Encoded():
		need = grant.UploadPartsProtocol
	}
	if v, ok := u.Router.FileProtocol(wsp, c.broker); !ok || v < need {
		return nil, kelso.New(problem.BrokerUpgradeNeeded, "the connection's broker runs no file uploads of this kind")
	}
	for _, f := range files {
		if err := u.Stages.Bind(c, wsp, f.ID, c.call.Call, c.rt.cfg.Clock.Now()); err != nil {
			return nil, err
		}
	}
	if c.call.Approval != "" {
		if err := c.rt.cfg.Approvals.UseGrant(c, wsp, c.call.Approval); err != nil {
			return nil, err
		}
	}
	signed, gid, err := c.signAction(p.Slot, rh, func(a *grant.Action) { a.Xfer, a.Up = grant.XferUpload, &up })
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
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
			Method: p.Method, Url: target, Headers: protoHeaders(p.Header), BodySize: up.BodySize(),
			CredentialSlot: p.Slot,
		}},
	}
	ctx, cancel := context.WithTimeout(c, UploadTimeout+hold)
	defer cancel()
	bodyR := io.MultiReader(readers...)
	res, err := u.Router.ExecuteUpload(ctx, core.ExecRequest{Workspace: wsp, Broker: c.broker, Exec: ex}, bodyR)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			c.addUploadGrant(gid, target)
			return nil, kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
		}
		c.unexecuted(true, nil, nil, nil)
		return nil, err
	}
	c.addUploadGrant(gid, target)
	c.unexecuted(false, res.Result, gid, rh)
	if r := res.Result; r != nil && r.GetStatus() == brokerv1.ExecResult_FAILED && r.GetRefusal() == grant.RefusalUploadMismatch {
		if len(r.GetReceipt()) > 0 {
			c.receipt(r.GetReceipt(), gid, rh)
		}
		return nil, &kelso.Error{Code: problem.FileChanged, Detail: "the staged bytes did not match the approved file; nothing was completed",
			Refusal: grant.RefusalUploadMismatch}
	}
	resp, err := c.response(res, gid, rh)
	c.mu.Lock()
	c.upAnswer = resp
	c.mu.Unlock()
	return resp, err
}

// sizeRefusal recognises a service's message refusing a file for its size. Each phrase names a size, not just a
// limit, so a refusal of another limit (a caption too long, too many items) stays the op's.
var sizeRefusal = regexp.MustCompile(`(?i)\b(too (large|big)|size limit|file size|(max|maximum) (file |upload |attachment )?size|larger than|exceed(s|ed|ing)? (the )?(max(imum)? )?(file |upload |attachment )?size)\b`)

// sizeValue is a size as a service writes one: a number with a byte unit ("5MB", "25 MiB", "10485760 bytes").
var sizeValue = regexp.MustCompile(`(?i)\b\d{1,12}(\.\d{1,3})? ?([KMGT]i?B|bytes)\b`)

// maxSizeValues bounds the sizes a detail quotes from one message.
const maxSizeValues = 3

// uploadRefusal makes a service's refusal of an upload step for the file's size file_too_large, for every upload op
// alike: when the op failed right after its upload step was answered with a 413, or with another 4xx whose message
// speaks of the file's size, and the op code named nothing more specific than invalid_input (the service's refusal as
// it classifies any 4xx, or its own invalid_input). The service's message is free text, which the caller is never shown
// (kit.Error: for the log only): the detail quotes only the sizes it names, a checked shape, so the limit shows where
// the service states one. Any other error is returned as it is.
func (c *runCtx) uploadRefusal(err error) error {
	c.mu.Lock()
	resp := c.upAnswer
	c.mu.Unlock()
	if resp == nil || resp.Status < 400 || resp.Status > 499 || resp.Status == http.StatusTooManyRequests {
		return err
	}
	var ce *kit.CallError
	var se *kit.Error
	switch {
	case errors.As(err, &ce):
		if ce.Code != problem.InvalidInput {
			return err
		}
	case errors.As(err, &se):
		if se.Status != resp.Status || se.Class != kit.ErrInvalidInput {
			return err
		}
	default:
		return err
	}
	msg := kit.ErrorFor(resp, c.rt.cfg.Clock.Now()).Message
	if resp.Status != http.StatusRequestEntityTooLarge && !sizeRefusal.MatchString(msg) {
		return err
	}
	detail := "the service refused the file as too large (status " + strconv.Itoa(resp.Status) + ")"
	if sizes := sizeValue.FindAllString(msg, maxSizeValues); len(sizes) > 0 {
		detail += "; sizes its message names: " + strings.Join(sizes, ", ")
	}
	return &kelso.Error{Code: problem.FileTooLarge, Detail: detail, Err: err}
}

// addUploadGrant records an upload step's grant and the host it went to, as its receipt v3 names it: the call
// entry's file object lists the hosts of every upload step (RunResult.UploadHosts).
func (c *runCtx) addUploadGrant(gid []byte, target string) {
	host := ""
	t, err := netguard.ParseURL(target)
	if err != nil {
		t, err = netguard.ParseSignedURL(target)
	}
	if err == nil {
		host = t.ReceiptHost()
	}
	c.addUploadStep(gid, host)
}

// addUploadStep records an upload step's grant and the host its receipt names, in step order: the call entry's file
// object lists the hosts (upHosts), and reconciliation refuses a receipt whose host the entry doesn't list.
func (c *runCtx) addUploadStep(gid []byte, host string) {
	c.mu.Lock()
	c.grants = append(c.grants, gid)
	c.upHosts = append(c.upHosts, host)
	c.mu.Unlock()
}

// UploadTimeout bounds one upload step: the bytes flow at the service's pace under credit.
const UploadTimeout = 10 * time.Minute
