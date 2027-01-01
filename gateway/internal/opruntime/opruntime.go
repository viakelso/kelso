// Package opruntime implements core.OpRuntime: it runs connector op code (connectors/kit) with a kit.Ctx whose Do
// checks each request against the op's manifest routes, signs a grant for it and executes it over the broker
// tunnel (02 The call path, steps 3 and 7; 06 Grant format).
//
// Describe runs op code that renders the summary and canonical targets (kit.AnyOp.Describe) with a Ctx whose Do
// sends nothing: steps 1 to 6 of the pipeline make no request of the call's own before the policy decision. A
// canonicaliser that needs a lookup, a preview that shows the current state and a check before a write send declared
// reads (kit.Read): separate, audited read executions outside the call's plan (reads.go); without Config.Audit they
// fail closed. Run executes an allowed or approved call:
//
//  1. kit.Prepare checks the request op code built against the manifest op (template identity, read ops only read,
//     allow-listed headers, body caps);
//  2. kit.BaseURL makes it absolute against the connection's resolved fence for the request's slot;
//  3. pkg/grant computes rh over the request exactly as sent and signs a 60-second grant for the broker Pick chose
//     (or the broker an approval statement named), with dh, the class, the chain and the decision;
//  4. for an approved call, ApprovalService.UseGrant counts the grant against the consumed statement first;
//  5. the broker's answer becomes a kit.Response (OK), a typed error (REFUSED → broker_refused with the refusal
//     code; FAILED → transient; UNKNOWN_OUTCOME → unknown_outcome, never retried), and its receipt is verified
//     against the broker's identity key when a BrokerKeys is configured.
//
// Errors are *kelso.Error. Service errors classified by the kit (kit.Error) map to problem codes in ErrorFor; the
// service's message never reaches the caller beyond the class.
package opruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tlog"
)

// Defaults.
const (
	// DefaultTimeout is how long one broker execution may take (06 Grant format: tmo default 30 s).
	DefaultTimeout = 30 * time.Second
	// GrantLifetime is exp - iat of the grants the runtime signs (≤ grant.MaxLifetimeSeconds).
	GrantLifetime = 60 * time.Second
	// MaxRequests bounds the requests one op run may send (kit.MaxRequests: a paginating op that loops forever is a
	// bug); the request past it is refused unsent (errRequestCap).
	MaxRequests = kit.MaxRequests
)

// GrantSigner returns the workspace's current grant-signing key (keywrap.PurposeGrantSign) as a grant.Signer whose key
// id is the one the workspace's keyset publishes. Each signing asks first whether by may still act, so one run can be
// stopped between two of its grants (37 The live check): the signer then fails with that refusal, a *kelso.Error.
type GrantSigner interface {
	GrantSigner(ctx context.Context, wsp core.WorkspaceID, by core.Principal) (grant.Signer, error)
}

// notSigned is the error of a grant that wasn't signed: the live check's refusal as it is, anything else internal.
func notSigned(err error) *kelso.Error {
	var ke *kelso.Error
	if errors.As(err, &ke) && ke.Code != problem.Internal {
		return ke
	}
	return kelso.Wrap(problem.Internal, err, "sign grant")
}

// CursorKeys returns the 32-byte AEAD keys that seal the workspace's pagination cursors (kit.CursorSealer). The
// gateway derives them from the workspace MAC key, one per MAC key version; they must never be stored. A sealed cursor
// names the version that sealed it, so a cursor handed out before a MAC key rotation still opens while the previous
// version is inside its overlap (ADR-0053).
//
// The keys of sealed values (Config.Values) come the same way, from another label.
type CursorKeys interface {
	// CursorKey returns the key new cursors are sealed with, and its version.
	CursorKey(ctx context.Context, wsp core.WorkspaceID) (key []byte, version uint32, err error)
	// CursorKeyVersion returns the key of one version while it still opens cursors (the active MAC key, or a retiring
	// one inside its overlap); ErrKeyVersion for any other version, and another error when it can't tell. Either makes
	// a cursor invalid.
	CursorKeyVersion(ctx context.Context, wsp core.WorkspaceID, version uint32) ([]byte, error)
}

// ErrKeyVersion: a key version that is unknown or no longer opens anything (CursorKeys).
var ErrKeyVersion = errors.New("opruntime: key version is unknown or retired")

// ContentTagKeys returns the keys of kit.ContentTagger, derived from the workspace MAC key and never those of
// CursorKeys; they must never be stored.
type ContentTagKeys interface {
	// ContentTagKey returns the key new tags are made with.
	ContentTagKey(ctx context.Context, wsp core.WorkspaceID) ([]byte, error)
	// ContentTagKeys returns the key of every MAC key version that still checks (ADR-0053), the current one first. The
	// versions can have gaps: one can be disabled, or end its overlap, before an older one.
	ContentTagKeys(ctx context.Context, wsp core.WorkspaceID) ([][]byte, error)
}

// BrokerKeys returns a broker's Ed25519 identity public key, to verify its receipts.
type BrokerKeys interface {
	IdentityPub(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID) (ed25519.PublicKey, error)
}

// Config wires a Runtime.
type Config struct {
	Registry    *catalog.Registry
	Connections catalog.Connections // the connection's config and major
	Router      core.BrokerRouter
	Signer      GrantSigner
	Approvals   core.ApprovalService // UseGrant for approved calls
	Cursors     CursorKeys           // seals pagination cursors
	Values      CursorKeys           // seals values (kit.ValueSealer), never the keys of Cursors; nil: ops with sealed values fail
	ContentTags ContentTagKeys       // nil: ops that tag content fail
	Brokers     BrokerKeys           // optional: receipts are then not verified
	Clock       core.Clock           // default: the system clock
	Usage       MCPUsage             // optional: counts the calls to servers with a daily limit
	Sensitive   SensitiveText        // optional: kit.HoldsBack is true without it
	Issuer      string               // grant iss: the gateway's canonical origin
	Timeout     time.Duration        // default DefaultTimeout
	// OnReceiptError is told when a receipt doesn't verify (the call already ran; alerting, not a refusal).
	OnReceiptError func(wsp core.WorkspaceID, brk core.BrokerID, call core.CallID, err error)
	// OnGrantKept is told when an approved run's grant stays counted although the broker's answer says it ran
	// nothing, because the refusal isn't proved by its signed receipt (refusalProof): for the log.
	OnGrantKept func(wsp core.WorkspaceID, brk core.BrokerID, call core.CallID, refusal string, err error)
	// Audit appends the audit entry of each declared read (kit.Read, reads.go). nil turns declared reads off: they fail
	// closed (target_unresolved for a lookup, a fixed error for a preview).
	Audit AuditFunc
	// Authorize decides each declared read by policy as a call of the read op. nil turns declared reads off, as
	// Audit does.
	Authorize ReadAuthorizer
	// DownloadReads decides the reads of a download op's metadata step in Describe by a pre-decision of the download op
	// (download_reads.go). nil decides them as calls of their read op.
	DownloadReads DownloadReadAuthorizer
	// WriteReads decides the declared reads a write makes in its Preview, Plan and Run by a pre-decision of their read
	// op and authorizes those bound to the write's target as part of it (write_reads.go). nil decides them as the
	// caller's own reads of the read op.
	WriteReads WriteReadAuthorizer
	// ReadRate limits declared reads per workspace, connection and chain root (default DefaultReadRate,
	// DefaultReadBurst).
	ReadRate ReadRate
	// Screen screens a preview's declared op reads (kit.ReadOp) as the read op's output. nil: a preview's op read
	// fails closed. A preview reads content only with kit.ReadOp; a raw kit.Read in a preview is refused.
	Screen ReadScreen
	// Files runs file downloads (download.go). nil: download ops answer deliver metadata only.
	Files *Files
	// Uploads runs file uploads (upload.go). nil: upload ops are refused (broker_upgrade_needed).
	Uploads *Uploads
	// FileItems refuses a download's metadata read holding an item the content filter withholds as a whole
	// (download_reads.go). nil: no item check.
	FileItems FileItemScreen
	// HostsApp reports whether a connection's own sign-in was made with an OAuth app of its broker pool's host: then only the
	// host can do something about a refusal of the app, and the texts say so. nil: no connection's was.
	HostsApp func(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool
}

// SensitiveText says whether a connection holds recognised sensitive text back (policy.Engine).
type SensitiveText interface {
	HoldsSensitive(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, latest bool) (bool, error)
}

// Runtime implements core.OpRuntime.
type Runtime struct {
	cfg    Config
	limits *limiter // declared reads (reads.go)
}

var _ core.OpRuntime = (*Runtime)(nil)

// New returns a Runtime. Registry, Connections, Router, Signer, Cursors and Issuer are required.
func New(cfg Config) (*Runtime, error) {
	if cfg.Registry == nil || cfg.Connections == nil || cfg.Router == nil || cfg.Signer == nil || cfg.Cursors == nil ||
		cfg.Issuer == "" {
		return nil, errors.New("opruntime: Registry, Connections, Router, Signer, Cursors and Issuer are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	cfg.Signer = usingSigner{of: cfg.Signer}
	return &Runtime{cfg: cfg, limits: newLimiter(cfg.ReadRate)}, nil
}

// usingSigner tells accessuse of every order that is signed, and the call that runs of one that isn't (core.Judge.Stopped). No
// broker runs anything without one, so no way to a service, a later one neither, can do work that isn't counted as use of its
// caller's access.
type usingSigner struct{ of GrantSigner }

func (s usingSigner) GrantSigner(ctx context.Context, wsp core.WorkspaceID, by core.Principal) (grant.Signer, error) {
	sg, err := s.of.GrantSigner(ctx, wsp, by)
	if err != nil {
		return nil, err
	}
	return toldSigner{sg}, nil
}

type toldSigner struct{ grant.Signer }

func (s toldSigner) Sign(ctx context.Context, message []byte) ([]byte, error) {
	sig, err := s.Signer.Sign(ctx, message)
	if err == nil {
		accessuse.Signed(ctx)
	} else {
		stopped(ctx, notSigned(err))
	}
	return sig, err
}

// stopped tells the call of ctx's run that the live check refused its next order. A key that can't be read isn't a refusal.
func stopped(ctx context.Context, err *kelso.Error) {
	if j := core.JudgeFrom(ctx); j != nil && j.Stopped != nil && err.Code != problem.Internal {
		j.Stopped(err)
	}
}

func (r *Runtime) entry(ctx context.Context, wsp core.WorkspaceID, def core.OpDef) (catalog.Connection, catalog.Entry, error) {
	conn, err := r.cfg.Connections.Get(ctx, wsp, string(def.Connection.ID))
	if err != nil {
		return catalog.Connection{}, catalog.Entry{}, err
	}
	e, ok := r.cfg.Registry.Op(conn.Ref.Connector, conn.Major, def.Op.ID, def.Op.Version)
	if !ok {
		return catalog.Connection{}, catalog.Entry{}, kelso.New(problem.NotFound, "op")
	}
	return conn, e, nil
}

// Describe implements core.OpRuntime: it validates input, renders the summary and the canonical targets (with the
// op's rule fields) and builds the descriptor. Nothing of the call's own is sent; a canonicaliser's lookups are
// declared reads (purpose lookup), and a failed one refuses the call with target_unresolved.
func (r *Runtime) Describe(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (core.Descriptor, string, error) {
	if op == nil {
		return core.Descriptor{}, "", kelso.New(problem.NotFound, "op")
	}
	conn, e, err := r.entry(ctx, p.Workspace, def)
	if err != nil {
		return core.Descriptor{}, "", err
	}
	now := r.cfg.Clock.Now()
	byTool, err := way(e.Manifest, e.Op, p, now)
	if err != nil {
		return core.Descriptor{}, "", err
	}
	if err := r.describeGate(ctx, p.Workspace, conn.Ref.ID, e.Op, input); err != nil { // download.go
		return core.Descriptor{}, "", err
	}
	dc := &describeCtx{Context: ctx, conn: kitConnection(conn), now: now, byTool: byTool,
		rd: r.newReader(ctx, p, conn, e, PurposeLookup, "")}
	d, err := op.Describe(dc, input)
	if dc.rd.failed() {
		return core.Descriptor{}, "", errLookupFailed(dc.rd.failure())
	}
	if err != nil {
		return core.Descriptor{}, "", ErrorFor(err)
	}
	opRef := def.Op
	desc := core.Descriptor{
		Workspace: p.Workspace, Connection: def.Connection, Tier: core.TierOp, Action: core.ActionCall, Op: &opRef,
		Args: d.Args, Targets: d.Targets, Principal: p,
		Session: core.SessionRef{ID: p.Session, Taint: core.TaintNone}, Now: dc.now,
	}
	if desc.Args == nil {
		desc.Args = map[string]any{}
	}
	if desc.Targets == nil {
		desc.Targets = map[string][]string{}
	}
	if err := r.describeFile(dc, e, op, input, &desc); err != nil { // download_describe.go
		return core.Descriptor{}, "", err
	}
	if err := r.describeUpload(ctx, p, e, input, &desc); err != nil { // upload.go
		return core.Descriptor{}, "", err
	}
	return desc, d.Summary, nil
}

// Preview renders the approval preview of a write (kit.AnyOp.RenderPreview) with a Ctx whose Do sends nothing; the
// current state it shows comes from declared reads (purpose preview), and a failed one refuses the call with a
// fixed error.
func (r *Runtime) Preview(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (kit.Preview, error) {
	conn, e, err := r.entry(ctx, p.Workspace, def)
	if err != nil {
		return kit.Preview{}, err
	}
	now := r.cfg.Clock.Now()
	byTool, err := way(e.Manifest, e.Op, p, now)
	if err != nil {
		return kit.Preview{}, err
	}
	dc := &describeCtx{Context: ctx, conn: kitConnection(conn), now: now, byTool: byTool,
		rd: r.newReader(ctx, p, conn, e, PurposePreview, "").forWrite(writeTargetsOf(ctx))}
	dc.rd.ownChecked = true
	pv, err := op.RenderPreview(dc, input)
	if dc.rd.failed() {
		return kit.Preview{}, dc.rd.heldIfNotOwn(previewFailed(dc.rd.failure(), err))
	}
	if err != nil {
		return kit.Preview{}, dc.rd.heldIfNotOwn(ErrorFor(err))
	}
	return pv, nil
}

// Plan is what a call will send, computed when a write is held without sending any request of its own.
type Plan struct {
	// RH is the hash of the first request: the request a wire:single op sends once approved (06 Approval statement:
	// rh for wire:single only). Declared reads are never part of the plan, so for an op that reads first (kit.Read)
	// it is the write's.
	RH []byte
	// Requests are the requests op code built before its first response was needed (for a wire:single op, the
	// only one), as approvals.BuildBinding takes them.
	Requests []kit.Request
	// NothingToSend: op code read (declared reads), found nothing to write and finished without building a request
	// of its own (a field update whose fields already hold their values), and each of its reads was the requester's
	// own outright allow (ops:read, token constraints, an allow decision of the read op). The call needs no approval:
	// it runs with RunRequest.NoWrite, whose reads are decided the same way. Otherwise the plan is empty and the write
	// is held like any.
	NothingToSend bool
}

// Plan runs op code up to its first request without sending it. Declared reads (kit.Read) on the way are sent
// (purpose plan) and answered, so the plan is the write that follows them; a failed one refuses the call with
// a fixed error. It fails with invalid_input when the op sends nothing; an op that only read and then had nothing
// to write (already in the asked-for state) gets an empty plan, or conflict for a wire:single op, whose approval
// must bind a write.
func (r *Runtime) Plan(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (Plan, error) {
	if op == nil {
		return Plan{}, kelso.New(problem.NotFound, "op")
	}
	conn, e, err := r.entry(ctx, p.Workspace, def)
	if err != nil {
		return Plan{}, err
	}
	now := r.cfg.Clock.Now()
	byTool, err := way(e.Manifest, e.Op, p, now)
	if err != nil {
		return Plan{}, err
	}
	pc := &planCtx{describeCtx: describeCtx{Context: ctx, conn: kitConnection(conn), now: now, byTool: byTool,
		rd: r.newReader(ctx, p, conn, e, PurposePlan, "").forWrite(writeTargetsOf(ctx))}, m: e.Manifest, op: e.Op, config: conn.Config}
	pc.rd.ownChecked = true
	_, runErr := op.Invoke(pc, input)
	if pc.rd.failed() {
		return Plan{}, pc.rd.heldIfNotOwn(previewFailed(pc.rd.failure(), runErr))
	}
	if pc.rh != nil {
		return Plan{RH: pc.rh, Requests: pc.reqs}, nil
	}
	if pc.err != nil {
		return Plan{}, pc.rd.heldIfNotOwn(pc.err)
	}
	if runErr != nil {
		return Plan{}, pc.rd.heldIfNotOwn(ErrorFor(runErr))
	}
	if pc.rd.count() > 0 {
		if def.Op.Wire == manifest.WireSingle {
			return Plan{}, pc.rd.heldIfNotOwn(kelso.New(problem.Conflict, "nothing to write for this input"))
		}
		// Only when each of its reads was the requester's own outright allow: else the plan's reads were
		// permitted by the write's decision alone, and running it unapproved would return what they read.
		return Plan{NothingToSend: !pc.rd.ownNot()}, nil
	}
	return Plan{}, kelso.New(problem.InvalidInput, "the op sends no request")
}

// Run implements core.OpRuntime.
func (r *Runtime) Run(ctx context.Context, call core.RunRequest) (core.RunResult, error) {
	var open atomic.Int64
	res, err := r.run(context.WithValue(ctx, openGrantsKey{}, &open), call)
	res.NothingSent = open.Load() == 0
	return res, err
}

// openGrantsKey is the context key of a run's open grants (*atomic.Int64): those signed and not known to have run
// nothing. Signing counts one, so a sending path that doesn't say what became of its grant leaves the run uncertain.
type openGrantsKey struct{}

// openGrant counts d open grants of the run.
func (c *runCtx) openGrant(d int64) {
	if c.Context == nil {
		return
	}
	if n, ok := c.Value(openGrantsKey{}).(*atomic.Int64); ok {
		n.Add(d)
	}
}

func (r *Runtime) run(ctx context.Context, call core.RunRequest) (core.RunResult, error) {
	d := call.Descriptor
	if call.Raw != nil {
		return r.runRaw(ctx, call)
	}
	if call.MCP != nil {
		return r.runMCP(ctx, call)
	}
	if call.Op == nil || d.Op == nil {
		return core.RunResult{}, kelso.New(problem.NotFound, "op")
	}
	switch call.Decision.Outcome {
	case core.OutcomeAllow, core.OutcomeAsk, core.OutcomeAskJudge:
	default:
		return core.RunResult{}, kelso.New(problem.PolicyDenied, "")
	}
	if call.Decision.Outcome != core.OutcomeAllow && call.Approval == "" && !call.NoWrite {
		return core.RunResult{}, kelso.New(problem.PolicyDenied, "not approved")
	}
	conn, e, err := r.entry(ctx, d.Workspace, call.Def)
	if err != nil {
		return core.RunResult{}, err
	}
	now := r.cfg.Clock.Now()
	byTool, err := way(e.Manifest, e.Op, d.Principal, now)
	if err != nil {
		return core.RunResult{}, err
	}
	brk := call.Broker
	if brk == "" {
		if brk, err = r.cfg.Router.Pick(ctx, d.Workspace, conn.Ref.ID); err != nil {
			return core.RunResult{}, err
		}
	}
	signer, err := r.cfg.Signer.GrantSigner(ctx, d.Workspace, d.Principal)
	if err != nil {
		return core.RunResult{}, kelso.Wrap(problem.Internal, err, "")
	}
	chainIDs := make([]string, len(d.Principal.Chain.IDs))
	for i, id := range d.Principal.Chain.IDs {
		chainIDs[i] = string(id)
	}
	ch, err := grant.ChainHash(chainIDs...)
	if err != nil {
		return core.RunResult{}, kelso.Wrap(problem.Internal, err, "chain")
	}
	rc := &runCtx{
		describeCtx: describeCtx{Context: ctx, conn: kitConnection(conn), now: now, byTool: byTool,
			rd: r.newReader(core.WithCall(ctx, call.Call), d.Principal, conn, e, PurposeCheck, brk)},
		rt: r, call: call, conn: conn, m: e.Manifest, op: e.Op, broker: brk, signer: signer,
		chain: grant.Chain{Root: chainIDs[0], Leaf: chainIDs[len(chainIDs)-1], H: ch},
	}
	rc.rd.decided = manifest.IsDownload(e.Op) // Its declared reads are decided by this call's decision
	if !call.NoWrite {
		rc.rd.forWrite(nonNil(d.Targets)) // A write's reads are authorized as part of it (write_reads.go)
	} // a NoWrite run has no approved write to cover its reads: each is the requester's own read

	out, err := rc.invoke(call)
	if err == nil {
		err = rc.blankAnswer()
	}
	grants, receipts := rc.executions()
	rc.mu.Lock()
	status, answered, last := rc.status, rc.answered, rc.last
	rc.mu.Unlock()
	res := core.RunResult{Grants: grants, Receipts: receipts, Broker: brk, Status: status, Answered: answered,
		Last: last, File: rc.fileObject(), UploadHosts: rc.upHosts}
	rc.addOpenings(&res)
	if err != nil {
		var failed error
		if f := rc.rd.failure(); f != nil && f.final != nil {
			failed = rc.afterLoss(f.final, err) // whatever op code made of the refused read: broker_upgrade_needed, policy_denied
		} else {
			failed = rc.unconfirmed(ErrorFor(rc.uploadRefusal(err)))
			if rc.liveRefused() {
				failed = rc.afterLoss(failed, err)
			}
		}
		if !kit.IsNotDone(err) {
			res.BrokenOff, failed = rc.brokenOff(failed), rc.withoutWait(failed)
		}
		return res, failed
	}
	b, err := json.Marshal(out)
	if err != nil {
		failed := kelso.Wrap(problem.Internal, err, "output")
		res.BrokenOff = rc.brokenOff(failed)
		return res, failed
	}
	res.Output = b
	return res, nil
}

// invoke runs the op code. A panic in it (connector code decoding a service response the agent may influence)
// fails this call, never the process: before anything was sent it is internal, after a request left it is an
// unknown outcome. The panic value is not kept: it may quote the response.
func (c *runCtx) invoke(call core.RunRequest) (out any, err error) {
	defer func() {
		if v := recover(); v != nil {
			c.mu.Lock()
			sent := c.sent
			c.mu.Unlock()
			code := problem.Internal
			if sent > 0 {
				code = problem.UnknownOutcome
			}
			out, err = nil, kelso.Wrap(code, fmt.Errorf("op %s panicked (%T)", call.Op.Definition().ID, v), "")
		}
	}()
	return call.Op.Invoke(c, call.Input)
}

func kitConnection(c catalog.Connection) kit.Connection {
	cfg := make(map[string]string, len(c.Config))
	for k, v := range c.Config {
		cfg[k] = v
	}
	return kit.Connection{ID: string(c.Ref.ID), Label: c.Ref.Label, Connector: c.Ref.Connector, Config: cfg, Account: c.AccountID}
}

// describeCtx is a kit.Ctx whose Do sends nothing. Its Read (reads.go) sends declared reads through rd; nil sends
// none.
type describeCtx struct {
	context.Context
	conn kit.Connection
	now  time.Time
	rd   *reader
	// byTool: the call goes by the op's tool, not the API (way)
	byTool bool
}

func (c *describeCtx) Request(method, pathTemplate string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, pathTemplate, opts...)
}
func (c *describeCtx) Do(req *kit.Request, out any) error {
	_, err := c.DoRaw(req)
	return err
}
func (c *describeCtx) DoRaw(*kit.Request) (*kit.Response, error) {
	return nil, kelso.New(problem.TargetUnresolved, "a lookup before the policy decision")
}
func (c *describeCtx) Connection() kit.Connection { return c.conn }
func (c *describeCtx) Now() time.Time             { return c.now }

// planCtx records the hash of the first request and stops.
type planCtx struct {
	describeCtx
	m      *manifest.Manifest
	op     manifest.Op
	config map[string]string
	rh     []byte
	reqs   []kit.Request
	err    error
}

var errPlanned = kelso.New(problem.Internal, "planned")

func (c *planCtx) Do(req *kit.Request, out any) error {
	_, err := c.DoRaw(req)
	return err
}

func (c *planCtx) DoRaw(req *kit.Request) (*kit.Response, error) {
	if c.rh != nil || c.err != nil {
		return nil, errPlanned
	}
	p, target, err := prepare(c.m, c.op, c.config, req)
	if err != nil {
		c.err = ErrorFor(err)
		return nil, c.err
	}
	rh, err := grant.RequestHash(p.Method, target, p.Header, p.Body)
	if err != nil {
		c.err = kelso.Wrap(problem.Internal, err, "request hash")
		return nil, c.err
	}
	c.rh = rh
	c.reqs = append(c.reqs, *req)
	return nil, errPlanned
}

func prepare(m *manifest.Manifest, op manifest.Op, config map[string]string, req *kit.Request) (*kit.Prepared, string, error) {
	p, err := kit.Prepare(op, m.Headers, m.Limits, req)
	if err != nil {
		return nil, "", err
	}
	base, err := p.TargetBaseURL(*m, config) // a route on a file host: an upload route (UP)
	if err != nil {
		return nil, "", err
	}
	return p, p.URL(base), nil
}

// runCtx is the Ctx of an executing call.
type runCtx struct {
	describeCtx
	rt     *Runtime
	call   core.RunRequest
	conn   catalog.Connection
	m      *manifest.Manifest
	op     manifest.Op
	broker core.BrokerID
	signer grant.Signer
	chain  grant.Chain

	mu         sync.Mutex
	sent       int
	grants     [][]byte
	openings   []tlog.Opening
	consumer   string            // for whom the grants were signed
	ways       []grantWay        // the way each grant took, less those that surely sent nothing (unexecuted); none for mail
	receipts   map[string][]byte // receipt hash by grant id: a request whose answer never came has none
	status     int
	httpStatus int                   // the service's last HTTP answer to a request of the op's own (0: none; unconfirmed)
	blank      bool                  // that answer was a 2xx that says nothing (blankAnswer)
	answered   bool                  // the last mail verb sent was executed: the server answered it (mail.go)
	last       string                // the last mail verb's grant outcome when it wasn't answered (mail.go)
	verbs      map[string]bool       // the verbs a mail write's run sent (mail.go): each at most once
	file       any                   // the call entry's file object (download.go)
	sentStages map[core.StageID]bool // the staged files an upload step sent (upload.go)
	toolRan    bool                  // a tool of the run's own ran, or may have (toolAnswer)
	upHosts    []string              // the host of every upload step sent, in order (upload.go)
	upAnswer   *kit.Response         // the service's answer when the last request sent was an upload step
	paced      time.Duration         // How long the run waited for the ceiling's pace (pace)
	wrote      bool                  // the service answered a write of the run's own and didn't refuse it (brokenOff)
	earlier    bool                  // the last answer came after one that set wrote (withoutWait)
	startBy    time.Time             // no request waits for the pace past it, zero for no such bound (StartBy)
	stopped    bool                  // after that, a request of the run's own failed without the service's answer (brokenOff)
	lost       bool                  // nobody knows what a request of the run's own did: its answer never came (afterLoss)
	unsigned   bool                  // the live check refused a grant for a request of the run's own (afterLoss)
}

// grantWay is the way (wayOf) of the grant gid.
type grantWay struct {
	gid []byte
	way string
}

// requestCap is the most requests this run may send (kit.RequestCap): MaxRequests, or an upload's declared writes
// for each of its staged files when they are more.
func (c *runCtx) requestCap() int {
	return kit.RequestCap(c.op, len(c.call.Descriptor.File.Staged()))
}

var (
	_ kit.Ctx          = (*runCtx)(nil)
	_ kit.CursorSealer = (*runCtx)(nil)
	_ kit.Clock        = (*runCtx)(nil)
	_ kit.StartLimiter = (*runCtx)(nil)
	_ kit.Tentativer   = (*runCtx)(nil)
)

// Tentative implements kit.Tentativer: the pipeline commits the record (core.RunRequest.Tentative).
func (c *runCtx) Tentative(fields json.RawMessage) error {
	if c.call.Tentative == nil {
		return nil
	}
	return c.call.Tentative(fields)
}

// Retract implements kit.Tentativer (core.RunRequest.Retract).
func (c *runCtx) Retract() error {
	if c.call.Retract == nil {
		return nil
	}
	return c.call.Retract()
}

// errNoWrite refuses a request of a call run without approval because its plan sent nothing (RunRequest.NoWrite):
// the item changed since the plan, so the write must be asked for again (and held).
var errNoWrite = &kit.Error{Class: kit.ErrConflict, Message: "the item changed since the call was checked; call again",
	Reason: "the item changed after the check that found nothing to write; call again"}

// noWrite refuses any request of op code's own in a NoWrite run, before anything is sent.
func (c *runCtx) noWrite() error {
	if c.call.NoWrite {
		return errNoWrite
	}
	return nil
}

func (c *runCtx) Do(req *kit.Request, out any) error {
	resp, err := c.DoRaw(req)
	if err != nil {
		return err
	}
	return kit.DecodeResponse(resp, out, c.rt.cfg.Clock.Now())
}

func (c *runCtx) DoRaw(req *kit.Request) (resp *kit.Response, err error) {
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
	p, target, err := prepare(c.m, c.op, c.conn.Config, req)
	if err != nil {
		return nil, err
	}
	rh, err := grant.RequestHash(p.Method, target, p.Header, p.Body)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "request hash")
	}
	return c.sendPaced(p, target, rh, n)
}

// sendPaced sends the n-th request of the run, waiting for the ceiling's pace as long as its budget allows.
func (c *runCtx) sendPaced(p *kit.Prepared, target string, rh []byte, n int) (*kit.Response, error) {
	execID := string(c.call.Call) + "." + strconv.Itoa(n)
	var waited time.Duration // how long this request waited for the pace
	for attempt := 0; ; attempt++ {
		id := execID
		if attempt > 0 {
			id += "r" + strconv.Itoa(attempt)
		}
		resp, notSent, err := c.send(p, target, rh, id)
		wait, again := c.pace(err, attempt, notSent, &waited, id)
		if !again {
			return resp, marked(err)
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

// StartBy implements kit.StartLimiter.
func (c *runCtx) StartBy(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.startBy = t
}

// marked adds the kit's mark to an error op code can go on after with less: an answer over the response limit, and a
// request the ceiling had no room for, which was not sent.
func marked(err error) error {
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		return err
	}
	var mark error
	switch {
	case ke.Refusal == grant.RefusalResponseTooLarge:
		mark = kit.ErrResponseTooLarge
	case ke.Code == problem.RateLimited:
		mark = kit.ErrRateBudget
	default:
		return err
	}
	out := *ke
	out.Err = errors.Join(ke.Err, mark)
	return &out
}

// Pacing. An op run of many requests (google.message.search reads every message it lists: up to MaxRequests) can outrun
// the connection's ceiling rate, and the broker refuses the request that doesn't fit with rate_limited and the wait
// until it would. Such a request was never sent, so the run waits and sends it again under a fresh grant, keeping to
// the ceiling's pace instead of failing the call. Only short waits are paced, for at most maxPaceRequest a request and
// maxPaceTotal a run; a longer wait is the caller's rate_limited with retry_after.
//
// Held requests (06 Held requests). A held call's approved run asks the broker to hold each request for its rate
// and rate group tokens for up to approvedHold (ExecRequest.hold_ms) rather than refuse it, so a multi-verb write on
// a busy connection (a mail send's submission and sent copy) waits for its turn instead of failing midway. A grant
// no broker executed (the router's refusal, the broker's rate_limited) goes back to the statement (ReturnGrant), so
// an approved run is paced like any other: its statement counts only grants a broker may have run.
//
// A burst of calls on one connection queues behind its concurrency (4 by default): the broker refuses each request that
// finds no free slot with a short busy wait it can't foresee. A request is paced for as long as its budget allows, not
// a fixed number of times, and its waits grow after a few refusals in a row, spread by the request's id, so the queued
// calls don't come back all at once. The gateway's own in-flight limit on the broker's tunnel refuses before sending,
// and is paced the same way. A rate or rate group refusal (a wait longer than busyWait) is sent again at most
// maxRateRetries times: a drained group still refuses its callers.
const (
	maxPaceWait    = 2 * time.Second
	maxPaceRequest = 20 * time.Second
	maxPaceTotal   = 30 * time.Second
	maxPaceRetries = 200                    // a backstop for busy refusals: the time budgets end a request's pacing first
	maxRateRetries = 8                      // a rate refusal (a longer wait than busyWait) is sent again at most this often
	busyWait       = 250 * time.Millisecond // the broker's busy refusal (ceiling.BusyRetry): no slot free now
	paceGrowAfter  = 4                      // refusals in a row before a request's waits grow
	paceGrowMax    = 3                      // doublings: a busy wait (250 ms) grows to 2 s
)

// approvedHold is how long the broker may hold a request of an approved run for its rate tokens (hold_ms). Its
// deadline and the gateway's wait for the answer grow by as much, so the request still has its whole timeout once
// it runs. The broker holds only while the grant's execution timeout (lim.tmo, unset here: 30 s) still fits before
// the deadline, so a Timeout below 30 s shortens the hold by the difference (none at 10 s or less).
const approvedHold = 20 * time.Second

// hold is how long the broker may hold this run's requests for their rate tokens: approvedHold for an approved
// run, none otherwise (06 Held requests).
func (c *runCtx) hold() time.Duration {
	if c.call.Approval != "" {
		return approvedHold
	}
	return 0
}

// unexecuted closes a grant that sent the service nothing (openGrant): the router refused it before sending (notSent), or
// the broker refused it with a refusal that sends nothing (sentNothing) and proved it (refusalProof). gid and rh are the
// grant's id and request hash, which the proof's receipt must name (without rh if notSent). The log then names no way for it. An approved run's grant also goes back to its statement
// (ReturnGrant) if the router refused it or ranNothing says so; any other stays counted there. A failed return leaves the
// grant counted: the run's next grant then fails closed if the statement is used up.
func (c *runCtx) unexecuted(notSent bool, r *brokerv1.ExecResult, gid, rh []byte) {
	wsp := c.call.Descriptor.Workspace
	back := c.call.Approval != "" && (notSent || ranNothing(r))
	if !notSent {
		if !sentNothing(r, c.call.Descriptor.MCP != nil || manifest.UsesTools(c.op)) {
			return
		}
		// The proof reads the broker's key as the return writes: past the run's own end, so a refusal that arrives
		// as the run is cancelled is still proved.
		ctx, cancel := audit.Outlive(c)
		defer cancel()
		if err := c.rt.refusalProof(ctx, wsp, c.broker, c.call.Call, r, gid, rh); err != nil {
			if back && c.rt.cfg.OnGrantKept != nil {
				c.rt.cfg.OnGrantKept(wsp, c.broker, c.call.Call, r.GetRefusal(), err)
			}
			return
		}
	}
	c.openGrant(-1)
	c.mu.Lock()
	c.ways = slices.DeleteFunc(c.ways, func(w grantWay) bool { return bytes.Equal(w.gid, gid) })
	c.mu.Unlock()
	if back {
		ctx, cancel := audit.Outlive(c)
		defer cancel()
		_ = c.rt.cfg.Approvals.ReturnGrant(ctx, wsp, c.call.Approval)
	}
}

// sentNothing reports whether a refusal says for certain that the broker sent the service nothing under the grant: the
// broker gives these codes only before it connects. mcp is a call of a service's MCP server, which is a session of
// several requests: there the codes about the credential and the server's address can come after the first of them.
//
// Every other code may come after a request, or isn't known here: response_too_large, account_mismatch and secret_in_file
// are about an answer, definition_changed about the tool list the server sent, grant_replayed means that the grant was used
// before, and route_mismatch is also what a mail server's expunge ends with after it read the mailbox.
func sentNothing(r *brokerv1.ExecResult, mcp bool) bool {
	if ranNothing(r) {
		return true
	}
	if r.GetStatus() != brokerv1.ExecResult_REFUSED {
		return false
	}
	switch r.GetRefusal() {
	case grant.RefusalProviderRule, grant.RefusalGrantInvalid, grant.RefusalUnknownKid, grant.RefusalWrongAudience, grant.RefusalGrantExpired,
		grant.RefusalConnectionUnknown, grant.RefusalCeilingDenied, grant.RefusalLocalOnly,
		grant.RefusalRequestMismatch, grant.RefusalXferMismatch, grant.RefusalChangeRequired, grant.RefusalStateMismatch,
		grant.RefusalEvidenceUnsupported, "sender_not_allowed":
		return true
	case grant.RefusalFenceViolation, grant.RefusalSSRFBlocked, grant.RefusalCredentialMissing, grant.RefusalCredentialMoved,
		grant.RefusalUseNotPermitted, grant.RefusalStoreUnavailable,
		grant.RefusalOAuthRefreshRejected, grant.RefusalOAuthClientRejected, grant.RefusalConflict:
		return !mcp
	}
	return false
}

// ranNothing reports whether the broker's answer says its grant ran nothing at the service: refused (the status
// the broker signs in the receipt as out "refused") with rate_limited (the request never left the limiter) or
// endpoint_unreachable. Every other answer may have run, including a failure after the connect (a mail transfer
// cut off midway).
//
// endpoint_unreachable counts for every action kind, not only the mail verbs that send it today: on an execution the
// code means the broker's connect to the endpoint failed, so no byte of the request left (32 Unreachable servers),
// and a verb's failure after its connect is never sent as it. (An identity probe also reports a sign-in that didn't
// answer in time as endpoint_unreachable, after its connect; a probe is a credential action, which no approved run
// sends, and it changes nothing at the service.) The broker signs that claim in its
// receipt (refusalProof requires the receipt for it), so a broker that ran a request and answered it as unreachable
// has a signed refusal in its log for a grant it executed: evidence against the broker, not a grant the gateway
// returned on an unsigned word (06 Held requests).
func ranNothing(r *brokerv1.ExecResult) bool {
	if r == nil || r.GetStatus() != brokerv1.ExecResult_REFUSED {
		return false
	}
	switch r.GetRefusal() {
	case grant.RefusalRateLimited, grant.RefusalEndpointUnreachable:
		return true
	}
	return false
}

// refusalProof checks that a refusal sentNothing accepts is the broker's signed word (06 Held requests): the frame's
// receipt verifies under the broker's identity key and names this broker, the grant gid, the request rh and the
// call, as verifyReceipt checks every receipt, and it says out "refused" with the frame's refusal code as its ref.
// A frame with no receipt proves only a rate_limited refusal: the broker refuses busy requests (its tunnel's
// in-flight cap, draining, buffered bodies) before it verifies the grant, tallies a full replay cache's refusal (step
// 4) and the rate limiter's refusals beyond its receipt budget (steps 5 and 6), and signs none of them. Such a
// refusal comes before any execution, and reconcile still shows a request the broker ran and answered as refused,
// since every execution has its receipt in the broker's log: as a receipt_mismatch when it was the call's last
// grant, else as a learned execution of an earlier grant the entry leaves unknown. endpoint_unreachable comes after the rate limiter, where every refusal is signed, so it needs its receipt (a
// broker whose receipt log fails sends it without one, and the grant then stays counted),
// and so does a rate_limited refusal that carries one. Without broker keys nothing verifies: only the receipt-less
// rate_limited refusal is proved.
func (r *Runtime) refusalProof(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, call core.CallID,
	res *brokerv1.ExecResult, gid, rh []byte) error {
	code := res.GetRefusal()
	b := res.GetReceipt()
	if len(b) == 0 {
		if code == grant.RefusalRateLimited {
			return nil
		}
		return fmt.Errorf("%s refusal without a receipt", code)
	}
	if r.cfg.Brokers == nil {
		return errors.New("no broker keys to verify the refusal's receipt")
	}
	rc, err := r.checkReceipt(ctx, wsp, brk, call, res, gid, rh)
	if err != nil {
		return err
	}
	if rc.Out != "refused" || rc.Ref != code {
		return fmt.Errorf("receipt says %s %q, not refused %q", rc.Out, rc.Ref, code)
	}
	return nil
}

// pace reports whether a refused request is sent again, and after how long. notSent says the router refused it
// before sending (no broker saw it); waited is the request's pacing so far, id its exec id.
func (c *runCtx) pace(err error, attempt int, notSent bool, waited *time.Duration, id string) (time.Duration, bool) {
	var ke *kelso.Error
	if err == nil || !errors.As(err, &ke) || ke.RetryAfter <= 0 || ke.RetryAfter > maxPaceWait ||
		attempt >= maxPaceRetries {
		return 0, false
	}
	if ke.Refusal != grant.RefusalRateLimited && (!notSent || ke.Code != problem.RateLimited) {
		return 0, false
	}
	// Only a busy refusal (a slot frees when a request ends) and the router's own refusal are paced for the whole
	// budget. A rate or rate group refusal carries its bucket's real wait: paced as long, a drained group would
	// never refuse a caller at all, so it is sent again only a few times.
	if !notSent && ke.RetryAfter > busyWait && attempt >= maxRateRetries {
		return 0, false
	}
	wait := paceWait(ke.RetryAfter, attempt, id)
	if *waited+wait > maxPaceRequest {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paced+wait > maxPaceTotal || !c.startBy.IsZero() && time.Now().Add(wait).After(c.startBy) {
		return 0, false
	}
	c.paced += wait
	*waited += wait
	return wait, true
}

// paceWait is the wait before attempt+1 of a request refused with base: base for the first paceGrowAfter refusals,
// then doubling, at most paceGrowMax times, plus up to a quarter more spread by the request's id; never more than
// maxPaceWait.
func paceWait(base time.Duration, attempt int, id string) time.Duration {
	w := base
	for i := paceGrowAfter; i <= attempt && i < paceGrowAfter+paceGrowMax; i++ {
		w *= 2
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	w += w / 4 * time.Duration(h.Sum32()%1024) / 1024
	return min(w, maxPaceWait)
}

// send signs one grant for a prepared request and sends it to the broker as exec id. notSent reports a refusal by
// the router before sending (no broker, the gateway's in-flight limit): no grant reached a broker.
func (c *runCtx) send(p *kit.Prepared, target string, rh []byte, id string) (resp *kit.Response, notSent bool, err error) {
	wsp := c.call.Descriptor.Workspace
	if err := c.useGrant(); err != nil {
		return nil, false, err
	}
	signed, gid, err := c.sign(p.Slot, rh)
	if err != nil {
		return nil, false, err
	}
	now := c.rt.cfg.Clock.Now()
	hold := c.hold()
	ex := &brokerv1.ExecRequest{
		ExecId: id, Grant: signed, HoldMs: uint32(hold.Milliseconds()), //nolint:gosec // G115: approvedHold
		DeadlineUnixMs: now.Add(c.rt.cfg.Timeout + hold).UnixMilli(),
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
			Method: p.Method, Url: target, Headers: protoHeaders(p.Header), BodySize: uint64(len(p.Body)),
			CredentialSlot: p.Slot,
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
			c.addGrant(gid) // the request may have left
			return nil, false, kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
		}
		// The router refused before sending (no broker, in-flight limit): no grant reached a broker.
		c.unexecuted(true, nil, gid, nil)
		return nil, true, err
	}
	c.addGrant(gid)
	c.unexecuted(false, res.Result, gid, rh)
	resp, err = c.response(res, gid, rh)
	return resp, false, err
}

// useWait is how long counting a grant of an approved call, or asking for the caller of a declared read, may take. No client
// waits for an approved call and could end it.
const useWait = 5 * time.Second

// useGrant counts the next request of an approved call against its approval, before its grant is signed. When the database
// doesn't answer in time nothing is signed, and the grant may count as used.
func (c *runCtx) useGrant() error {
	if c.call.Approval == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(c, useWait)
	defer cancel()
	err := c.rt.cfg.Approvals.UseGrant(ctx, c.call.Descriptor.Workspace, c.call.Approval)
	if err != nil && ctx.Err() != nil && c.Err() == nil {
		return c.unrecorded(err)
	}
	return err
}

// start commits that the request under grant gid may run (core.RunRequest.Started), as the last step before the router
// gets it. When that fails the grant is not sent. A write that has sent another one before may have changed something, so
// its outcome is unknown and no caller is invited to repeat it.
func (c *runCtx) start(gid []byte) error {
	if c.call.Started == nil {
		return nil
	}
	err := c.call.Started(c, c.broker, gid)
	if err == nil {
		return nil
	}
	c.unexecuted(true, nil, gid, nil)
	return c.unrecorded(err)
}

// unrecorded is the error of a request that wasn't sent because the database didn't take its record.
func (c *runCtx) unrecorded(err error) error {
	if open, ok := c.Value(openGrantsKey{}).(*atomic.Int64); ok && open.Load() > 0 && c.call.Descriptor.Op.Kind != manifest.KindRead {
		return kelso.Wrap(problem.UnknownOutcome, err, "kelso couldn't record the call's next request, so it wasn't sent; check at the service before trying again")
	}
	return kelso.Wrap(problem.Transient, err, "kelso couldn't record the request, so it wasn't sent")
}

// response turns a broker's answer into the op code's response: the receipt is recorded, a refusal or failure
// becomes the caller's error.
func (c *runCtx) response(res core.ExecResult, gid, rh []byte) (*kit.Response, error) {
	r := res.Result
	if r == nil {
		return nil, kelso.New(problem.UnknownOutcome, "no result")
	}
	if len(r.GetReceipt()) > 0 {
		c.receipt(r, gid, rh)
	}
	switch r.GetStatus() {
	case brokerv1.ExecResult_OK:
	case brokerv1.ExecResult_REFUSED:
		return nil, c.hostsApp(refusalOf(r))
	case brokerv1.ExecResult_FAILED:
		return nil, &kelso.Error{Code: problem.Transient, Detail: "broker: request failed", Refusal: r.GetRefusal()}
	default:
		// The request may have reached the service (a timeout, a dropped tunnel, a response failing the broker's
		// checks): the refusal code says why the outcome is unknown.
		return nil, &kelso.Error{Code: problem.UnknownOutcome, Detail: "broker", Refusal: r.GetRefusal()}
	}
	h := r.GetHttp()
	if h == nil {
		return nil, kelso.New(problem.UnknownOutcome, "no http response")
	}
	c.mu.Lock()
	c.status = int(h.GetStatus())
	c.httpStatus = c.status
	c.blank = isBlank(c.status, res.Body)
	// A refusal made no change; a 5xx or a 408 may have.
	c.earlier = c.wrote
	c.wrote = c.wrote || c.status < 400 || c.status >= 500 || c.status == http.StatusRequestTimeout
	c.mu.Unlock()
	header := http.Header{}
	for _, kv := range h.GetHeaders() {
		header.Add(kv.GetName(), kv.GetValue())
	}
	return &kit.Response{Status: int(h.GetStatus()), Header: header, Body: res.Body}, nil
}

// executions returns the grants sent and their receipt hashes, one per grant in the same order (nil for a grant
// whose receipt never came back: a timeout, a dropped tunnel), so the entry's receipt is the last grant's own.
func (c *runCtx) executions() (grants, receipts [][]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	grants = slices.Clone(c.grants)
	if len(c.receipts) > 0 {
		receipts = make([][]byte, len(grants))
		for i, g := range grants {
			receipts[i] = c.receipts[string(g)]
		}
	}
	return grants, receipts
}

// addOpenings sets on res what the entry records of the grants beside executions.
func (c *runCtx) addOpenings(res *core.RunResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	res.Openings, res.Consumer = slices.Clone(c.openings), c.consumer
	if n := len(c.ways); n > 0 {
		res.Way = c.ways[n-1].way
	}
	api, tool := c.rd.took()
	for _, w := range c.ways {
		api, tool = api || w.way == manifest.WayAPI, tool || w.way == manifest.WayTool
	}
	switch {
	case api:
		res.KeptWay = manifest.WayAPI
	case tool:
		res.KeptWay = manifest.WayTool
	}
}

func (c *runCtx) addGrant(gid []byte) {
	c.mu.Lock()
	c.grants = append(c.grants, gid)
	c.mu.Unlock()
}

// DefaultRateRetry is the retry delay of a rate_limited refusal that names none.
const DefaultRateRetry = time.Second

// refusal maps a broker refusal code to the caller's error (06 Verification order).
func refusal(code string) error {
	switch code {
	case grant.RefusalStoreUnavailable:
		return &kelso.Error{Code: problem.BrokerStoreUnavailable, Refusal: code,
			Detail: "the broker can't read its store or its list of products; whoever runs kelso has to look at the broker's host"}
	case grant.RefusalDefinitionChanged:
		return &kelso.Error{Code: problem.DefinitionChanged, Refusal: code,
			Detail: "the tool's definition changed since it was pinned; an admin must review it"}
	case grant.RefusalCredentialMissing:
		return &kelso.Error{Code: problem.BrokerRefused, Refusal: code,
			Detail: "the connection's credential slot is empty: an admin puts a credential in (kelso connections credential)"}
	case grant.RefusalCredentialMoved:
		return &kelso.Error{Code: problem.BrokerRefused, Refusal: code, Detail: "the connection now goes to a server its " +
			"credential wasn't entered for: an admin enters it again (kelso connections credential)"}
	case grant.RefusalUseNotPermitted:
		return notPermitted("")
	case grant.RefusalProviderRule: // refusalOf names the rule where the broker does
		return &kelso.Error{Code: problem.ProviderRule, Refusal: code,
			Detail: nothingWasSent + "the service's own terms don't let AI agents in this way; this is the service's rule, not a setting of kelso"}
	case grant.RefusalRateLimited:
		// An older broker sends no wait with some of its rate refusals: rate_limited always carries one.
		return &kelso.Error{Code: problem.RateLimited, Refusal: code, RetryAfter: DefaultRateRetry}
	}
	return &kelso.Error{Code: problem.BrokerRefused, Detail: code, Refusal: code}
}

// nothingWasSent begins the detail of a refusal of which that is certain.
const nothingWasSent = "Nothing was sent: "

// refusalOf maps a refused ExecResult to the caller's error (refusal), with the broker's wait (retry_after_ms, a
// rate group's refusal) as the retry delay of rate_limited, and the servers a credential_moved refusal names.
func refusalOf(r *brokerv1.ExecResult) error {
	if r.GetRefusal() == grant.RefusalRateLimited && r.GetRetryAfterMs() > 0 {
		return &kelso.Error{Code: problem.RateLimited, Refusal: r.GetRefusal(),
			RetryAfter: time.Duration(r.GetRetryAfterMs()) * time.Millisecond,
			Detail:     grant.RefusalDetail(r.GetRefusal(), r.GetRefusalDetail())}
	}
	if d := grant.RefusalDetail(r.GetRefusal(), r.GetRefusalDetail()); d != "" {
		switch r.GetRefusal() {
		case grant.RefusalDefinitionChanged: // only an op's tool has a detail; nobody pinned it, so nobody can review it
			return &kelso.Error{Code: problem.DefinitionChanged, Refusal: r.GetRefusal(), Detail: "the service changed the tool " +
				"behind this operation, so kelso didn't call it: " + d + "; it works again once the connector is updated"}
		case grant.RefusalProviderRule:
			return &kelso.Error{Code: problem.ProviderRule, Refusal: r.GetRefusal(), Detail: nothingWasSent + d}
		case grant.RefusalCredentialMoved:
			d += " (an admin: kelso connections credential)"
			fallthrough
		case grant.RefusalCeilingDenied:
			return &kelso.Error{Code: problem.BrokerRefused, Refusal: r.GetRefusal(), Detail: nothingWasSent + d}
		}
	}
	if r.GetRefusal() == grant.RefusalUseNotPermitted {
		return notPermitted(appuse.Reason(r.GetRefusalDetail()))
	}
	return refusal(r.GetRefusal())
}

// hostsApp puts core.HostAppText in the place of advice that nobody in the workspace can follow.
func (r *Runtime) hostsApp(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, err error) error {
	var ke *kelso.Error
	if r.cfg.HostsApp == nil || !errors.As(err, &ke) ||
		ke.Refusal != grant.RefusalOAuthClientRejected && ke.Refusal != grant.RefusalCredentialMoved || !r.cfg.HostsApp(ctx, wsp, con) {
		return err
	}
	told := *ke
	told.Detail = core.HostAppText
	if strings.HasPrefix(ke.Detail, nothingWasSent) {
		told.Detail = nothingWasSent + core.HostAppText
	}
	return &told
}

func (c *runCtx) hostsApp(err error) error {
	return c.rt.hostsApp(c, c.call.Descriptor.Workspace, c.conn.Ref.ID, err)
}

// whoChanges says for each reason who can change it (40 Where it is decided). No sentence names another product or its app.
var whoChanges = map[appuse.Reason]string{
	appuse.NotAuthorizedForConsumer: "nobody agreed to this use of the connection's account, or they withdrew it; " +
		"whoever may reconnect the account can agree again by signing in, or by entering its token again, or connect the account " +
		"separately for this use; if neither helps, whoever runs kelso has to look at it",
	appuse.ScopesNotAgreed: "the service gave this connection more rights than were agreed to for this use, as it does after an earlier " +
		"sign-in, and this needs them or doesn't say what it needs; signing in again doesn't change that, but operations " +
		"within what was agreed to work",
	appuse.SharedAppOutsideProduct: "the app behind this connection is shared, and this use of it isn't permitted; whoever runs kelso can permit it",
	appuse.AppOfAnotherProduct: "the app behind this connection belongs to another product; whoever runs kelso may permit it, " +
		"or the account is connected through another app",
	appuse.AppNotVerified:   "the app that this connection was signed in with isn't known; whoever may reconnect the account signs in again",
	appuse.OwnAppNotStated:  "an owner has to state that the app behind this connection is their own",
	appuse.AppNotAuthorized: "this isn't enabled for the app behind this connection; whoever runs kelso can enable it",
}

// notPermitted is the broker's refusal to use a connection's credential. A reason that this gateway doesn't know isn't passed
// on: it is the broker's text.
func notPermitted(why appuse.Reason) error {
	d, ok := whoChanges[why]
	if !ok {
		d, why = "the broker doesn't permit this use of the connection's account", ""
	}
	return &kelso.Error{Code: problem.UseNotPermitted, Refusal: grant.RefusalUseNotPermitted, Reason: string(why), Detail: d}
}

func (c *runCtx) sign(slot string, rh []byte) ([]byte, []byte, error) {
	return c.signAction(slot, rh, nil)
}

// signAction signs a grant for one request; mod, when set, completes its action (an upload's xfer and up).
func (c *runCtx) signAction(slot string, rh []byte, mod func(*grant.Action)) ([]byte, []byte, error) {
	if err := c.noWrite(); err != nil { // every sending path signs here: no grant for a NoWrite run
		return nil, nil, err
	}
	d := c.call.Descriptor
	gid := make([]byte, 16)
	if _, err := rand.Read(gid); err != nil {
		return nil, nil, kelso.Wrap(problem.Internal, err, "gid")
	}
	now := c.rt.cfg.Clock.Now()
	end := now.Add(GrantLifetime)
	if until := c.call.Until; !until.IsZero() && until.Before(end) {
		if end = until; end.Unix() <= now.Unix() {
			return nil, nil, kelso.New(problem.Transient, "too late to send the request")
		}
	}
	effects := make([]grant.Effect, 0, len(d.Op.Effects))
	for _, e := range d.Op.Effects {
		effects = append(effects, grant.Effect(e))
	}
	rules := append([]string{}, c.call.Decision.Rules...)
	pv := c.call.Decision.PolicyVersion
	g := grant.Grant{
		V: grant.Version, Iss: c.rt.cfg.Issuer, Aud: string(c.broker), Wsp: string(d.Workspace), Gid: gid,
		Iat: uint64(now.Unix()), Exp: uint64(end.Unix()), //nolint:gosec // times after 1970
		Call: string(c.call.Call), Con: string(d.Connection.ID),
		Act: grant.Action{K: grant.ActionHTTP, Op: d.Op.ID + "@" + strconv.Itoa(d.Op.Version), Slot: slot, RH: rh,
			DH: append([]byte(nil), c.call.DH[:]...)},
		Cls:   grant.Class{Kind: d.Op.Kind, Eff: effects, Crit: d.Op.Critical()},
		Chain: c.chain,
		Dec:   grant.Decision{Out: string(c.call.Decision.Outcome), PV: pv[:], Rules: rules},
	}
	if raw := c.call.Raw; raw != nil { // A raw request's grant names the raw tier and the broker's kind
		g.Act.Op, g.Cls.Kind = raw.GrantOp, raw.GrantKind
	}
	if mod != nil {
		mod(&g.Act)
	}
	if err := c.rt.name(&g.Act, c.m, d.Principal, d.Workspace, c.broker); err != nil { // after mod, which may replace the action
		return nil, nil, err
	}
	// A broker that lost its session meanwhile gets a grant that names nobody, and earlier receipts still name the consumer.
	if g.Act.Consumer != "" {
		c.mu.Lock()
		c.consumer = g.Act.Consumer
		c.mu.Unlock()
	}
	signed, err := grant.Sign(c, c.signer, g)
	if err != nil {
		ke := notSigned(err)
		if ke.Code != problem.Internal {
			c.mu.Lock()
			c.unsigned = true
			c.mu.Unlock()
		}
		return nil, nil, ke
	}
	c.openGrant(1)
	if k := g.Act.K; k == grant.ActionHTTP || k == grant.ActionMCP {
		c.mu.Lock()
		c.ways = append(c.ways, grantWay{gid: gid, way: wayOf(k)})
		c.mu.Unlock()
	}
	return signed, gid, nil
}

// receipt verifies an answer's receipt when broker keys are configured and records its hash and opening.
func (c *runCtx) receipt(a audit.SignedAnswer, gid, rh []byte) {
	sum, openings := sha256.Sum256(a.GetReceipt()), audit.Openings(a)
	c.mu.Lock()
	if c.receipts == nil {
		c.receipts = make(map[string][]byte)
	}
	c.receipts[string(gid)] = sum[:]
	c.openings = append(c.openings, openings...)
	c.mu.Unlock()
	if c.rt.cfg.Brokers == nil {
		return
	}
	c.rt.verifyReceipt(c, c.call.Descriptor.Workspace, c.broker, c.call.Call, a, gid, rh)
}

// verifyReceipt checks a receipt against the broker's identity key, the grant, the request and the call when broker
// keys are configured, and tells OnReceiptError when it doesn't verify. A caller that has gone is no reason for that, so
// the key is read past the run's end.
func (r *Runtime) verifyReceipt(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, call core.CallID, a audit.SignedAnswer, gid, rh []byte) {
	if r.cfg.Brokers == nil {
		return
	}
	ctx, cancel := audit.Outlive(ctx)
	defer cancel()
	if _, err := r.checkReceipt(ctx, wsp, brk, call, a, gid, rh); err != nil && r.cfg.OnReceiptError != nil {
		r.cfg.OnReceiptError(wsp, brk, call, err)
	}
}

// checkReceipt verifies a receipt under the broker's identity key (Brokers, which must be set) and checks that it
// names the broker, the grant, the request and the call. A receipt with a commitment is checked with its opening.
func (r *Runtime) checkReceipt(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, call core.CallID, a audit.SignedAnswer, gid, rh []byte) (grant.Receipt, error) {
	pub, err := r.cfg.Brokers.IdentityPub(ctx, wsp, brk)
	if err != nil {
		return grant.Receipt{}, err
	}
	rc, err := grant.VerifyReceipt(a.GetReceipt(), pub)
	if err != nil {
		return grant.Receipt{}, err
	}
	if rc.V >= grant.ReceiptV4 { // it holds no request hash: its opening does
		o := audit.ReceiptOpening(a)
		if o == nil {
			return grant.Receipt{}, errors.New("receipt without its opening")
		}
		if err := o.Opens(rc); err != nil {
			return grant.Receipt{}, err
		}
		rc.RH = o.RH
	}
	switch {
	case rc.Brk != string(brk) || grant.BrokerID(pub) != string(brk):
		return grant.Receipt{}, errors.New("receipt names another broker")
	case !bytes.Equal(rc.Gid, gid):
		return grant.Receipt{}, errors.New("receipt names another grant")
	case !grant.EqualHash(rc.RH, rh):
		return grant.Receipt{}, errors.New("receipt names another request")
	case rc.Call != string(call):
		return grant.Receipt{}, errors.New("receipt names another call")
	}
	return rc, nil
}

// SealCursor implements kit.CursorSealer under the workspace's current cursor key: the key's version (4 bytes, big
// endian) followed by the AEAD ciphertext, whose associated data also binds the version.
func (c *runCtx) SealCursor(plaintext, aad []byte) ([]byte, error) {
	if c.rt.cfg.Cursors == nil {
		return nil, kelso.New(problem.CursorInvalid, "no cursor key")
	}
	key, v, err := c.rt.cfg.Cursors.CursorKey(c, c.call.Descriptor.Workspace)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "cursor key")
	}
	head := readHead(c.call.Read)
	sealed, err := aead.SealWithKey(key, plaintext, cursorAAD(v, head, aad))
	if err != nil {
		return nil, err
	}
	return append(binary.BigEndian.AppendUint32(head, v), sealed...), nil
}

// OpenCursor implements kit.CursorSealer: it opens a cursor under the version it names, while that version still
// opens cursors. Every failure makes the cursor invalid.
func (c *runCtx) OpenCursor(sealed, aad []byte) ([]byte, error) {
	if c.rt.cfg.Cursors == nil {
		return nil, kelso.New(problem.CursorInvalid, "no cursor key")
	}
	head, sealed := cutReadHead(sealed)
	if len(sealed) < 4 {
		return nil, kelso.New(problem.CursorInvalid, "")
	}
	v := binary.BigEndian.Uint32(sealed[:4])
	key, err := c.rt.cfg.Cursors.CursorKeyVersion(c, c.call.Descriptor.Workspace, v)
	if err != nil {
		return nil, kelso.Wrap(problem.CursorInvalid, err, "cursor key")
	}
	return aead.OpenWithKey(key, sealed[4:], cursorAAD(v, head, aad))
}

// cursorAAD binds the cursor key's version, and the approval a long read's cursor names, to the connector's associated
// data.
func cursorAAD(v uint32, head, aad []byte) []byte {
	b := []byte("kelso-cursor-v2\x00")
	if len(head) > 0 {
		b = append([]byte("kelso-cursor-read-v1\x00"), head...)
	}
	return append(binary.BigEndian.AppendUint32(b, v), aad...)
}

func protoHeaders(h http.Header) []*brokerv1.Header {
	out := make([]*brokerv1.Header, 0, len(h))
	for k, vs := range h {
		for _, v := range vs {
			out = append(out, &brokerv1.Header{Name: k, Value: v})
		}
	}
	// Deterministic order for tests and logs; the broker hashes sorted pairs itself.
	sortHeaders(out)
	return out
}

func sortHeaders(hs []*brokerv1.Header) {
	for i := 1; i < len(hs); i++ {
		for j := i; j > 0 && (hs[j-1].Name > hs[j].Name || hs[j-1].Name == hs[j].Name && hs[j-1].Value > hs[j].Value); j-- {
			hs[j-1], hs[j] = hs[j], hs[j-1]
		}
	}
}

// GrantID renders a gid for audit entries (hex).
func GrantID(gid []byte) string { return hex.EncodeToString(gid) }
