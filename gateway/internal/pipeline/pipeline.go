// Package pipeline runs one op call through the gateway's fixed sequence of stages (02 The call path):
//
//  1. authenticate: the principal the HTTP layer authenticated, its scope for the op's kind;
//  2. resolve: the connection visible to the principal, the op, the input (core.Catalog);
//  3. describe: the request descriptor with canonical targets and the descriptor hash dh (core.OpRuntime);
//  4. outbound: content checks on what goes out (a hook);
//  5. decide: policy, CEL, floor and taint (core.PolicyEngine);
//  6. approve: an ask outcome is held (core.ApprovalService.Hold) and the caller gets approval_required;
//  7. execute: op code builds requests, each goes to the broker with a grant (core.OpRuntime.Run);
//  8. shape: the output is the op's projection (the kit projects inside Run);
//  9. screen: the rule-based content filter (core.ContentFilter): masking, withholding, markers;
//  10. wrap: the screening block next to the data;
//  11. log: one audit entry, with the same redactions as the response;
//  12. emit: thin events to subscribers (a hook here).
//
// The order is fixed for every tier and is observable through Config.Recorder, which the tests use to prove it.
// Steps 1 to 6 run before any network call to a service. Every refusal, at any step, returns a *kelso.Error and
// appends a refusal entry to the audit log; every execution appends a call entry.
//
// An approved call is executed by ExecuteApproved: the approval is claimed exactly once (approved → executing,
// which re-checks the requester's lineage and re-decides with the approval counted), the stored input runs with
// grants counted against the consumed statement, the output goes through steps 8 to 12, and the approval is
// finished as executed, failed or unknown. The result is kept for the requester in a short-lived in-memory store
// (Results), which the wait endpoint reads. Calls paused for a service question instead use workspace-sealed durable
// journals and requester-only terminal results (08 The service's own question).
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tunnelwire"
	"viakelso.com/kelso/screen"
)

// Step names one stage of the pipeline.
type Step string

// The stages, in their fixed order.
const (
	StepAuthenticate Step = "authenticate"
	StepResolve      Step = "resolve"
	StepDescribe     Step = "describe"
	StepOutbound     Step = "outbound"
	StepDecide       Step = "decide"
	StepApprove      Step = "approve"
	StepExecute      Step = "execute"
	StepShape        Step = "shape"
	StepScreen       Step = "screen"
	StepWrap         Step = "wrap"
	StepLog          Step = "log"
	StepEmit         Step = "emit"
)

// Order is the fixed order of the stages.
var Order = []Step{StepAuthenticate, StepResolve, StepDescribe, StepOutbound, StepDecide, StepApprove, StepExecute,
	StepShape, StepScreen, StepWrap, StepLog, StepEmit}

// Recorder is told each stage as it starts. Tests use it to check the order; production leaves it nil.
type Recorder func(call core.CallID, step Step)

// Planner is the part of the op runtime that looks at a write before it is held: the requests it will send (for
// the statement's binding and rh) and its preview. *opruntime.Runtime implements it.
type Planner interface {
	Plan(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (opruntime.Plan, error)
	Preview(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (kit.Preview, error)
}

// FieldMaps returns an op's field map for the content filter. *catalog.Catalog implements it.
type FieldMaps interface {
	FieldMap(ctx context.Context, wsp core.WorkspaceID, def core.OpDef) (*manifest.ContentMap, error)
}

// FilterConfigs returns a connection's content-filter configuration (data rules, locks, partitions) for one call.
type FilterConfigs interface {
	FilterConnection(ctx context.Context, p core.Principal, def core.OpDef) (screen.Connection, error)
}

// WithheldStore seals withheld values (screen.FilteredOutput.Withheld) for later release, in the caller's
// transaction. Values outside a work session can't be released and are dropped by the caller.
type WithheldStore interface {
	Put(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, owner core.WithheldOwner, origin core.Origin,
		values []screen.WithheldValue) error
}

// OutboundChecker is step 4: outbound content checks (10 Outbound checks). The default checks nothing.
type OutboundChecker interface {
	CheckOutbound(ctx context.Context, d core.Descriptor, input json.RawMessage) error
}

// WriteMarker records an executed call's write marks in its transaction (actor.via): metadata only, never content. It
// records nothing for reads and for a user's own writes; an error is a store failure and fails the call's log like the
// audit entry's.
type WriteMarker interface {
	RecordWrite(ctx context.Context, q *store.Queries, call core.CallID, d core.Descriptor) error
}

// Event is a thin event (13 Events): ids and a type, never content.
type Event struct {
	Workspace  core.WorkspaceID
	Type       string // "call.completed", "approval.requested"
	Call       core.CallID
	Connection core.ConnectionID
	Op         string
	Approval   core.ApprovalID
}

// Emitter is step 12. nil emits nothing.
type Emitter interface {
	Emit(ctx context.Context, e Event)
}

// TxFunc runs fn in a transaction scoped to a workspace: *store.Store.WithWorkspace.
type TxFunc func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// Config wires a Pipeline. Catalog, Runtime, Policy, Approvals, Filter, Audit and Tx are required.
type Config struct {
	Catalog core.Catalog
	Runtime core.OpRuntime
	Planner Planner // optional: without it, writes are held without a preview or a binding
	// Stages binds an upload's staged file to its call and deletes it when the call ends. Optional: without it upload
	// ops never reach the pipeline (the op runtime refuses them in Describe).
	Stages           core.FileStages
	Policy           core.PolicyEngine
	Approvals        core.ApprovalService
	ServiceQuestions ServiceQuestions // optional until the complete person-answering path is configured
	// DropQuestion, when set, tells a broker run that nobody will answer its live question. Best effort.
	DropQuestion func(wsp core.WorkspaceID, broker core.BrokerID, run int64, continuation string)
	Filter       core.ContentFilter
	FieldMaps    FieldMaps     // optional: no field map means every long string is free text
	Filters      FilterConfigs // optional: default filter configuration
	Withheld     WithheldStore // optional: withheld values are then dropped (core.WithheldStore implements it)
	// Optional hooks: FilterConfig configures the content filter per connection when Filters is nil; Taints observes
	// every screening; Delimiter wraps the screened result.
	FilterConfig core.FilterConfig
	Taints       core.TaintTracker
	Delimiter    Delimiter
	// InternalOps runs approved kelso.* ops inside the gateway (core.InternalOp); an approved kelso.* op without an
	// entry fails closed.
	InternalOps core.InternalOps
	// Used is told of each call that counts as use of its caller's access (05 Whose use it is), with who asked: when its
	// first order to a broker is signed, and when an internal op ran. Optional.
	Used     func(ctx context.Context, p core.Principal)
	Outbound OutboundChecker
	Emitter  Emitter
	Audit    core.AuditLog
	// Stands is the caller of a request that runs, d.Principal, as they stand now: an error if their access is over or no longer
	// covers d. With it a call is judged again before each order that is signed for it (05 The live check). Optional.
	Stands   func(ctx context.Context, d core.Descriptor) (core.Principal, error)
	Tx       TxFunc
	Clock    core.Clock
	Recorder Recorder
	Results  *Results // optional: results of approved calls for the wait endpoint
	// OnAuditError is told when an audit entry could not be appended after the fact (a refusal's entry; the
	// refusal still stands). Entries of executions are appended before the response and fail the call (OnLateError).
	OnAuditError func(error)
	// OnLateError is told the step that failed after the service answered, and why: the caller's error names neither
	// (afterAnswer).
	OnLateError func(core.CallID, Step, error)

	// Writes (optional) records each executed write's marks in the call's transaction, for actor.via on the events of
	// the items it wrote to; *attribution.Log implements it. Nil records nothing.
	Writes WriteMarker
	// Keeps records and drops kept items (keep.go); optional: without it nothing is kept.
	Keeps KeepStore

	// Raw requests (raw.go), each optional: without RawConnections and RawClassifier raw calls are not_found; without
	// Patterns no owner pattern classifies them.
	RawConnections RawConnections
	RawClassifier  RawClassifier
	Patterns       PatternSource

	// Vendor MCP tools (2r, mcp.go), optional: without MCPServers (and RawConnections) tool calls are not_found;
	// without Pins no tool is known.
	MCPServers MCPServers
	Pins       PinSource
	// ListTimeout and MaxResponse bound a listing of tools over all servers of a connector: the time in which they must
	// have answered, and the size, of one answer. Defaults: opruntime.DefaultTimeout and tunnelwire.DefaultMaxResponse.
	ListTimeout time.Duration
	MaxResponse int64

	// Activity (optional) notes each call's outcome on its connection in the transaction of the call's audit entry,
	// for the connection's health view; StoreActivity implements it. Nil records nothing.
	Activity ActivityRecorder

	// Consents refuses a kept result whose consumer withdrew from the credential it came by, and a call that the broker would
	// refuse, before anybody is asked to approve it (40 Where it is decided). Required.
	Consents consents.Loader

	// Starts records each call before its first request leaves, so that one whose gateway ends has its entry all the same.
	// The gateway always sets it; nil records nothing.
	Starts *callstart.Records
}

// Pipeline runs calls. It is safe for concurrent use.
type Pipeline struct{ cfg Config }

// New returns a Pipeline.
func New(cfg Config) (*Pipeline, error) {
	if cfg.Catalog == nil || cfg.Runtime == nil || cfg.Policy == nil || cfg.Approvals == nil || cfg.Filter == nil ||
		cfg.Audit == nil || cfg.Tx == nil || cfg.Consents == nil {
		return nil, errors.New("pipeline: Catalog, Runtime, Policy, Approvals, Filter, Audit, Tx and Consents are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.ListTimeout <= 0 {
		cfg.ListTimeout = opruntime.DefaultTimeout
	}
	if cfg.MaxResponse <= 0 {
		cfg.MaxResponse = tunnelwire.DefaultMaxResponse
	}
	if cfg.Results != nil && cfg.Taints != nil {
		cfg.Results.taints = cfg.Taints // a result read in another work session taints it (Results.Look)
	}
	p := &Pipeline{cfg: cfg}
	if cfg.Results != nil {
		cfg.Results.may, cfg.Results.kept = p.mayHave, cfg.Consents.Kept
		if cfg.ServiceQuestions != nil {
			cfg.Results.service = cfg.ServiceQuestions.StoredServiceResult
		}
	}
	return p, nil
}

// CallRequest is one op call as the API received it.
type CallRequest struct {
	Principal  core.Principal
	Connection string // id or label
	Op         string // "github.issue.get" or "github.issue.get@1"
	Input      json.RawMessage
	DryRun     bool
	Ending     *Ending // what else ends with the call; nil: nothing
}

// Ending is something that ends together with a call: the approval it ran on, the Idempotency-Key it was sent with.
type Ending struct {
	// Key, when set, is linked to the call before its first request leaves, so that the recovery ends it with the call. If
	// it isn't reserved any more, nothing leaves.
	Key *callstart.Key
	// In records that end in q, the transaction of the entry that says how the call ended, so that both are there or
	// neither: a gateway that stops in between can't leave one without the other. It gets what the caller is told, may
	// run again when the transaction does, and uses no connection but q.
	In func(ctx context.Context, q *store.Queries, resp CallResponse, err error) error
	// Done runs once that transaction is committed. A call that is held, only tried (DryRun) or whose end couldn't be
	// recorded doesn't run it: its caller then ends what belongs to it.
	Done func()
}

// Call statuses.
const (
	StatusOK               = "ok"
	StatusDryRun           = "dry_run"
	StatusApprovalRequired = "approval_required"
	// StatusToolError is a vendor MCP tool call that ran and that the server answered with isError: true (the
	// tool failed, 31 Custom MCP servers) or with a question (MCPToolAsked). Its answer is the data, screened like any; the call is not a success.
	StatusToolError = "tool_error"
)

// CallResponse is the outcome of a call that was not refused.
type CallResponse struct {
	ActingUser *core.ActingUser
	Call       core.CallID
	Status     string // StatusOK, StatusToolError, StatusDryRun or StatusApprovalRequired
	Output     json.RawMessage
	Screening  *screen.Screening
	Decision   core.Decision
	DH         [32]byte
	Approval   *core.Approval // StatusApprovalRequired
	// Internal is the result of an approved internal op (kelso.*@N), for the requester's wait; Output and Screening are
	// then empty.
	Internal *InternalResult
}

// run is the state of one call through the pipeline.
type run struct {
	service  *serviceRun
	p        *Pipeline
	call     core.CallID
	pr       core.Principal
	def      core.OpDef
	op       kit.AnyOp
	desc     core.Descriptor
	summary  string
	dh       [32]byte
	decision core.Decision
	decided  bool
	input    json.RawMessage
	approval core.ApprovalID
	way      string // the way the finished call took (core.RunResult.KeptWay)
	// read is the approval that the cursor of a long read names, or that its first page runs on; covered says that this
	// page needed it and it held.
	read    core.ApprovalID
	covered bool
	// noWrite: the held write's plan found nothing to send, so it runs without an approval (RunRequest.NoWrite).
	noWrite bool
	step    Step
	stages  []core.StageID   // the call's staged files, once Describe resolved them
	raw     *core.RawRequest // A raw call's request (raw.go)
	mcp     *core.MCPCall    // 2r: a vendor tool call (mcp.go)
	// mcpManifest is the manifest whose tool patterns classified the call's tool, mcpTool that tool's address.
	mcpManifest *manifest.Manifest
	mcpConfig   map[string]string
	mcpTool     string
	pinned      bool // the tool call is bound to the definition the owner pinned
	// shape, when set, turns the runtime's output into what is screened, and wrap the screened output into the
	// caller's: a tool listing screens the definitions alone and adds kelso's hashes and pin states after (mcp.go).
	shape, wrap func(json.RawMessage) (json.RawMessage, error)
	// answerBy, unless zero, is when the service must have answered. It doesn't bound kelso's own work on the answer: a
	// large tool list that arrived in time would be lost to a slow machine's screening.
	answerBy  time.Time
	renewal   *Renewal                                                          // a renewal the keeper runs (keep.go)
	joint     *Ending                                                           // what ends with the call (CallRequest.Ending, ExecuteApproved)
	stopped   atomic.Pointer[kelso.Error]                                       // why the next request of the running call wasn't signed (judged)
	shown     []core.OpRef                                                      // the reads that filled the answer (leaveOut)
	hidErrors bool                                                              // the answer left out errors that the service reported
	forCall   bool                                                              // a tool listing that a tool call makes for itself (mcp.go currentTool)
	released  string                                                            // the reason a renewal released its item (keep.go recordKeeps)
	gone      bool                                                              // an end op found its item gone (RenewResult.Gone)
	ending    bool                                                              // renewal is ended instead of renewed (keep.go End)
	start     *callstart.Record                                                 // set once the call runs, if Config.Starts is
	again     func(context.Context, core.ConnectionNow) (core.Principal, error) // judges an approved call again (core.Claimed.Again)
	taken     bool                                                              // another gateway took the call for lost and has recorded its end
	browser   *core.BrowserCall                                                 // the gateway's own call at a browser provider (browser.go)
	used      core.UsedSlots                                                    // by which credentials the service answered (origin)
	by        []string                                                          // the slots that count while it hasn't
	internal  *core.Origin                                                      // of an approved op of kelso's own, which calls no service
}

// end runs fn, which appends the entry of the call's end, and in the same transaction what ends with the call; resp and
// err are what the caller is told. The record of the call's start goes first: without it another gateway has ended the
// call, and nothing is written (taken). What ends with the call comes next, so that an approval is locked before any row
// fn writes, as everywhere else.
func (r *run) end(ctx context.Context, resp CallResponse, err error, fn func(q *store.Queries) error) error {
	return r.p.cfg.Tx(ctx, r.pr.Workspace, func(q *store.Queries) error {
		r.taken = false
		if r.start != nil {
			own, err := r.start.EndIn(ctx, q)
			if err != nil {
				return err
			}
			if r.taken = !own; r.taken {
				return nil
			}
		}
		if r.joint != nil {
			if err := r.joint.In(ctx, q, resp, err); err != nil {
				return err
			}
		}
		return fn(q)
	})
}

// ended tells what ends with the call that its end is recorded. When another gateway recorded it, the caller is told what
// that one wrote.
func (r *run) ended() error {
	if r.start != nil {
		r.start.Ended()
	}
	if r.taken {
		return &kelso.Error{Code: problem.UnknownOutcome, Call: string(r.call), Approval: string(r.approval), Sent: true,
			Reached: kelso.ReachedUnknown, Detail: "the gateway lost its database for too long and the call was recorded as unknown; check at the service before trying again"}
	}
	if r.joint != nil {
		r.joint.Done()
	}
	return nil
}

// left reports whether what ends with the call is not this run's to end: another gateway has ended the call, or its end
// couldn't be recorded and the recovery will.
func (r *run) left() bool { return r.taken || r.start != nil && r.start.Left() }

// kept marks ctx for the entry of a call whose record keeps it from being lost.
func (r *run) kept(ctx context.Context) context.Context {
	if r.start != nil && r.start.Left() {
		return audit.Kept(ctx)
	}
	return ctx
}

// Records tells whether calls are recorded before they leave (Config.Starts).
func (p *Pipeline) Records() bool { return p.cfg.Starts != nil }

// recordStart gives the run the record of its start, which done closes.
func (r *run) recordStart(rr *core.RunRequest) (done func()) {
	if r.p.cfg.Starts == nil {
		return func() {}
	}
	if r.start != nil {
		rr.Started = r.start.Grant
		return r.start.Close
	}
	c := callstart.Call{ID: r.call, Principal: r.pr, Connection: r.def.Connection, Approval: r.approval, Decision: r.decision}
	c.Op, c.Tier = r.opTier()
	if f := r.desc.File; f != nil {
		c.Upload = f.Direction == core.FileUpload && f.Stage != nil
	}
	if r.joint != nil {
		c.Key = r.joint.Key
	}
	r.start = r.p.cfg.Starts.Open(c)
	rr.Started = r.start.Grant
	return r.start.Close
}

func (r *run) enter(s Step) {
	r.step = s
	if r.p.cfg.Recorder != nil {
		r.p.cfg.Recorder(r.call, s)
	}
}

// Call runs a call through steps 1 to 12. A refused call returns a *kelso.Error carrying the call id; a held call
// returns StatusApprovalRequired.
func (p *Pipeline) Call(ctx context.Context, req CallRequest) (CallResponse, error) {
	r := &run{p: p, call: core.CallID(ids.New(ids.PrefixCall)), pr: req.Principal, input: req.Input,
		joint: req.Ending}
	ctx = r.with(ctx)
	resp, err := r.call1to6(ctx, req)
	if err != nil {
		if r.decided && r.decision.Outcome == core.OutcomeDeny {
			r.dropStage(ctx, core.StageDenied)
		}
		return CallResponse{}, r.refuse(ctx, err)
	}
	if resp != nil {
		resp.ActingUser = r.pr.ActingUser
		return *resp, nil
	}
	for _, st := range r.stages {
		if err := p.cfg.Stages.Bind(ctx, r.pr.Workspace, st, r.call, time.Time{}); err != nil {
			return CallResponse{}, r.refuse(ctx, err)
		}
	}
	out, err := r.execute(ctx, core.RunRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, Def: r.def,
		Op: r.op, Input: r.input, DH: r.dh, NoWrite: r.noWrite, Read: r.read})
	if err != nil {
		r.dropStage(ctx, core.StageFailed)
	} else {
		r.dropStage(ctx, core.StageExecuted)
	}
	out.ActingUser = r.pr.ActingUser
	return out, err
}

// dropStage deletes the call's staged file: a stage serves one call, whatever its outcome (25 Staging). A held
// call's stage ends with its approval instead (approvals end).
func (r *run) dropStage(ctx context.Context, why core.StageDeleteReason) {
	if r.p.cfg.Stages == nil {
		return
	}
	for _, st := range r.stages {
		ctx, cancel := audit.Outlive(ctx)
		err := r.p.cfg.Stages.Delete(ctx, r.pr.Workspace, st, why)
		cancel()
		if err != nil && r.p.cfg.OnAuditError != nil {
			r.p.cfg.OnAuditError(err) // the sweep deletes it at its expiry
		}
	}
}

// CanonicalInput returns an op's input in its canonical form (kit.InputCanonicalizer: alias fields folded into
// their canonical ones); an op without aliases gets its input back unchanged. The pipeline uses it before it
// describes or hashes a call, and the HTTP API before it hashes an Idempotency-Key's request.
func CanonicalInput(op kit.AnyOp, input json.RawMessage) (json.RawMessage, error) {
	ci, ok := op.(kit.InputCanonicalizer)
	if !ok {
		return input, nil
	}
	out, err := ci.CanonicalInput(input)
	if err != nil {
		return nil, opruntime.ErrorFor(err)
	}
	return out, nil
}

// CanonicalCallInput resolves req's op for its principal and returns its input in canonical form (CanonicalInput).
// It falls back to the input as given when the op doesn't resolve or the input doesn't decode: the call itself
// then fails the same way, so the fallback never lets a request through.
func (p *Pipeline) CanonicalCallInput(ctx context.Context, req CallRequest) json.RawMessage {
	opID, version, err := parseOpRef(req.Op)
	if err != nil {
		return req.Input
	}
	_, op, err := p.cfg.Catalog.Resolve(ctx, req.Principal, req.Connection, opID, version)
	if err != nil || op == nil {
		return req.Input
	}
	out, err := CanonicalInput(op, req.Input)
	if err != nil {
		return req.Input
	}
	return out
}

func (r *run) call1to6(ctx context.Context, req CallRequest) (*CallResponse, error) {
	p := r.p
	// 1. Authenticate: the HTTP layer did; here the principal must exist and hold a call scope at all.
	r.enter(StepAuthenticate)
	if r.pr.ID == "" || r.pr.Workspace == "" {
		return nil, kelso.New(problem.Unauthenticated, "")
	}
	if !r.pr.HasScope(core.ScopeOpsRead) && !r.pr.HasScope(core.ScopeOpsWrite) {
		return nil, core.MissingScope(r.pr, core.ScopeOpsRead)
	}
	// 2. Resolve.
	r.enter(StepResolve)
	opID, version, err := parseOpRef(req.Op)
	if err != nil {
		return nil, err
	}
	def, op, err := p.cfg.Catalog.Resolve(ctx, r.pr, req.Connection, opID, version)
	if err != nil {
		return nil, err
	}
	if op == nil {
		return nil, kelso.New(problem.NotFound, "op")
	}
	r.def, r.op = def, op
	// ops:read only for a read; any other kind, unknown ones too, needs ops:write (fails closed, as on MCP).
	scope := core.ScopeOpsWrite
	if def.Op.Kind == manifest.KindRead {
		scope = core.ScopeOpsRead
	}
	if !r.pr.HasScope(scope) {
		return nil, core.MissingScope(r.pr, scope)
	}
	if len(r.input) == 0 {
		r.input = json.RawMessage("{}")
	}
	// The input's canonical form: an op's alias fields folded into their canonical ones (slack.reaction.add's ts
	// into timestamp), so the descriptor, its hash, a hold, the run and the audit only ever see one name.
	if r.input, err = CanonicalInput(op, r.input); err != nil {
		return nil, err
	}
	// 3. Describe (validates the input against the op's schema).
	r.enter(StepDescribe)
	desc, summary, err := p.cfg.Runtime.Describe(ctx, r.pr, def, op, r.input)
	if err != nil {
		return nil, err
	}
	desc.Now = p.cfg.Clock.Now()
	r.desc, r.summary = desc, SafeSummary(summary, targetIDs(desc.Targets)...)
	if f := desc.File; f != nil && f.Direction == core.FileUpload && f.Stage != nil {
		// The descriptor hash, the approval's bind and the audit name the staged bytes (25 Approvals).
		if p.cfg.Stages == nil {
			return nil, kelso.New(problem.BrokerUpgradeNeeded, "this gateway runs no file uploads")
		}
		if r.input, err = opruntime.FillStageSHA(r.input, f.Staged()); err != nil {
			return nil, err
		}
		for _, st := range f.Staged() {
			r.stages = append(r.stages, st.ID)
		}
	}
	dh, err := dhOf(r.pr.Workspace, def, r.input)
	if err != nil {
		return nil, hashRefusal("body", err)
	}
	r.dh = [32]byte(dh)
	// 4. Outbound content checks.
	r.enter(StepOutbound)
	if err := p.checkOutbound(ctx, desc, r.input); err != nil {
		return nil, err
	}
	// 5. Decide.
	r.enter(StepDecide)
	r.decision = p.cfg.Policy.Decide(ctx, desc, core.DecisionContext{DryRun: req.DryRun})
	r.decided = true
	if err := r.usable(ctx); err != nil {
		return nil, err
	}
	if r.def.LongRead {
		if r.read = opruntime.ReadApproval(r.input); r.read != "" && needsApproval(r.decision) {
			if r.decision, r.covered, err = r.coversPage(ctx, desc, r.decision, false); err != nil {
				return nil, err
			}
		}
	}
	if req.DryRun {
		if err := r.dryRunChecks(ctx); err != nil {
			return nil, err
		}
		resp := &CallResponse{Call: r.call, Status: StatusDryRun, Decision: r.decision, DH: r.dh}
		if err := r.logDryRun(ctx); err != nil {
			return nil, err
		}
		return resp, nil
	}
	switch r.decision.Outcome {
	case core.OutcomeAllow:
		return nil, r.checkLocks(ctx, desc)
	case core.OutcomeAsk, core.OutcomeAskJudge:
		// ask_judge is ask (07): there is no judge.
		r.decision.Outcome = core.OutcomeAsk
	default:
		return nil, core.Denial(r.decision)
	}
	if err := r.checkLocks(ctx, desc); err != nil {
		return nil, err
	}
	// 6. Approve.
	r.enter(StepApprove)
	a, err := r.hold(ctx)
	if errors.Is(err, errNothingToSend) {
		// Nothing to approve: the write's values are already in place. It runs now, refused should it want to
		// write after all (RunRequest.NoWrite), and answers as an approved one would (a field update's changed []).
		r.noWrite = true
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.emit(ctx, Event{Type: "approval.requested", Approval: a.ID})
	return &CallResponse{Call: r.call, Status: StatusApprovalRequired, Decision: r.decision, DH: r.dh, Approval: &a}, nil
}

// with is ctx for the run's requests: the op runtime's declared reads carry the call id, and every answer tells its slot.
func (r *run) with(ctx context.Context) context.Context {
	return core.WithUsedSlots(core.WithCall(ctx, r.call), &r.used)
}

// origin is what the run has by now came by: its answer, and what its reads showed. Before the service answered anything that
// is what the caller said for the credential that the call would use.
func (r *run) origin() core.Origin {
	if r.internal != nil {
		return *r.internal
	}
	slots := r.used.List()
	if len(slots) == 0 {
		slots = r.by
	}
	if len(slots) == 0 {
		slots = r.desc.Slots
	}
	return core.CameBy(r.def.Connection.ID, r.pr.Consumer(), slots...)
}

// usable refuses a call that the policy doesn't deny if its caller may not use the connection's credential. The policy comes
// first, so that a caller without access learns nothing more.
func (r *run) usable(ctx context.Context) error {
	if r.decision.Outcome == core.OutcomeDeny {
		return nil
	}
	slot, err := r.p.cfg.Consents.ToCome(ctx, r.pr.Workspace, core.SlotUse{Connection: r.def.Connection.ID, Consumer: r.pr.Consumer(),
		Slots: r.desc.Slots, Scopes: r.def.Scopes, History: r.def.TiedHistory})
	if slot != "" {
		r.by = []string{slot}
	}
	return err
}

// dryRunChecks applies to a dry run the op's own input checks that the real call would apply before it is held or
// sent (08 Dry run): a write's preview, which refuses what the op refuses (a Telegram text with a bot command or a
// start link, a blank or oversized text) with the error the real call would answer. Run applies the same checks
// when the call is allowed, the preview when it is held, so a dry run that passes them says what the call would
// do. A dry run that policy denies stops at the decision, as the call does. Nothing is held, planned or sent; a
// preview's declared reads are reads, audited like the call's.
func (r *run) dryRunChecks(ctx context.Context) error {
	p := r.p
	if p.cfg.Planner == nil || r.def.Op.Kind == manifest.KindRead {
		return nil
	}
	switch r.decision.Outcome {
	case core.OutcomeAllow, core.OutcomeAsk, core.OutcomeAskJudge:
	default:
		return nil
	}
	ctx = opruntime.WithWriteTargets(ctx, r.desc.Targets)
	if _, err := p.cfg.Planner.Preview(ctx, r.pr, r.def, r.op, r.input); err != nil && !errors.Is(err, kit.ErrNoPreview) {
		return err
	}
	return nil
}

func needsApproval(d core.Decision) bool {
	return d.Outcome == core.OutcomeAsk || d.Outcome == core.OutcomeAskJudge
}

// coversPage decides a page that asks under the approval its cursor names.
func (r *run) coversPage(ctx context.Context, d core.Descriptor, asked core.Decision, keepTaint bool) (core.Decision, bool, error) {
	asked.Outcome = core.OutcomeAsk // ask_judge is ask (07)
	return r.p.cfg.Approvals.CoversPage(ctx, r.read, d, asked, keepTaint)
}

// checkLocks refuses a call of an op waiting on a lock (manifest locks) while another call holds it on one of the
// same target values: approved and not yet run, or running. google.draft.update and google.draft.delete wait on the
// lock an approved google.draft.send holds on its draft, so the draft isn't changed or deleted under the send the
// approver decided. The pipeline checks before a call is decided further (allowed or held) and again before an
// approved call runs (ExecuteApproved).
func (r *run) checkLocks(ctx context.Context, d core.Descriptor) error {
	keys := manifest.LockKeys(r.def.Locks, d.Targets, false)
	if len(keys) == 0 {
		return nil
	}
	holder, err := r.p.cfg.Approvals.LockHolder(ctx, r.pr.Workspace, d.Connection.ID, keys)
	if err != nil {
		return err
	}
	if holder != "" {
		return kelso.New(problem.Conflict, "approval "+string(holder)+" holds this "+lockNoun(keys[0])+
			" for a write that is approved and hasn't run yet; try again after it has run, expired or been cancelled")
	}
	return nil
}

// lockNoun names a lock key's resource kind for a refusal: its name, without the value.
func lockNoun(key string) string {
	name, _, _ := strings.Cut(key, ":")
	return name
}

// unplannedRH is the request hash a held wire:single write gets when its plan failed (opruntime.UnplannedError): no
// request hashes to it.
var unplannedRH = sha256.Sum256([]byte("kelso: no planned request"))

// unplannedText renders a plan's error for the approver: its code and detail (a kelso error's, never a cause's text).
func unplannedText(err error) string {
	var ke *kelso.Error
	if errors.As(err, &ke) && ke.Detail != "" {
		return string(ke.Code) + " (" + ke.Detail + ")"
	}
	return string(kelso.CodeOf(err))
}

// errNothingToSend is hold's answer for a write whose plan sends nothing: the call runs without an approval.
var errNothingToSend = errors.New("nothing to send")

func (r *run) hold(ctx context.Context) (_ core.Approval, err error) {
	p := r.p
	if len(r.stages) > 0 {
		// A hold that fails after binding the stage (the plan, the preview, the hold itself) leaves no stage bound to a
		// call that never runs.
		defer func() {
			if err != nil {
				r.dropStage(ctx, core.StageFailed)
			}
		}()
	}
	h := core.HoldRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, DH: r.dh, Summary: r.summary,
		Input: r.input, N: 1, Locks: manifest.LockKeys(r.def.Locks, r.desc.Targets, true)}
	if h.Summary == "" {
		h.Summary = r.def.Title
	}
	if pv, ok := approvals.FileHold(&h); ok { // A held download binds its file step (approvals/file_card.go)
		h.Preview = r.maskPreview(ctx, pv)
	}
	if len(r.stages) > 0 {
		// The stages are this call's from now on, until its approval ends (approvals end deletes them).
		for _, st := range r.stages {
			if err := p.cfg.Stages.Bind(ctx, r.pr.Workspace, st, r.call, time.Time{}); err != nil {
				return core.Approval{}, err
			}
		}
		ctx = opruntime.WithStages(ctx, r.desc.File.Staged())
	}
	if r.def.Op.Kind == manifest.KindRead && h.N == 1 && r.def.Op.Wire != manifest.WireSingle {
		// A read isn't planned, so what it needs isn't known: it may send what any run may.
		h.N = kit.MaxRequests
	}
	if r.def.LongRead {
		if err := r.holdLongRead(ctx, &h); err != nil {
			return core.Approval{}, err
		}
	}
	if p.cfg.Planner != nil && r.def.Op.Kind != manifest.KindRead { // an unknown kind is planned as a write
		// The write's declared reads in Plan and Preview are authorized as part of it (opruntime write_reads.go).
		ctx := opruntime.WithWriteTargets(ctx, r.desc.Targets)
		plan, err := p.cfg.Planner.Plan(ctx, r.pr, r.def, r.op, r.input)
		var unplanned *opruntime.UnplannedError
		if err != nil && !errors.As(err, &unplanned) {
			return core.Approval{}, err
		}
		if plan.NothingToSend && len(r.stages) == 0 {
			return core.Approval{}, errNothingToSend
		}
		if r.def.Op.Wire == manifest.WireSingle {
			h.RH = plan.RH
			if unplanned != nil {
				// No request to bind: a hash no request has, so the approved run sends nothing it wasn't shown
				// (it meets the plan's error again, or the broker refuses the request).
				h.RH = unplannedRH[:]
			}
		} else {
			h.N = 0 // the service decides how many requests a multi-request write needs; Hold defaults it
			switch {
			case r.def.Op.Transfer == core.TransferUpload && !r.def.PerVerb:
				// An upload is several writes of its own (Slack: upload URL, bytes, share; Notion: create, send,
				// attach), at most one per route (or GraphQL document) the op declares and file it sends; its declared
				// reads don't count.
				h.N = r.def.Routes * max(1, len(r.stages))
			case r.def.Routes > 0:
				// A mail write sends each verb it declares at most once (mail.message.send: smtp.submit, imap.list
				// for the sent folder, imap.append; opruntime mail.go); its declared reads don't count. A mail
				// upload (mail.message.attach.send) streams every staged file within each verb that carries the
				// message, so it too is one grant per verb.
				h.N = r.def.Routes
			}
		}
		reqs := plan.Requests
		if len(reqs) == 0 { // nothing to send, or an unplanned write: bind its target as a planned request would
			reqs = approvals.InputRequests(r.def.Paths, r.input)
		}
		b, err := approvals.BuildBinding(r.def.Bind, reqs)
		if err != nil {
			return core.Approval{}, kelso.Wrap(problem.Internal, err, "binding")
		}
		h.Bind, h.BH = b.Bind, b.BH
		var pv kit.Preview
		if unplanned == nil {
			pv, err = p.cfg.Planner.Preview(ctx, r.pr, r.def, r.op, r.input)
			if errors.As(err, &unplanned) {
				err = nil
			}
			if err != nil && !errors.Is(err, kit.ErrNoPreview) {
				return core.Approval{}, err
			}
		}
		if unplanned != nil {
			// The write's reads saw something the caller may not read (opruntime.UnplannedError): the caller is
			// answered like for any held write, and only the approver sees why it would fail.
			pv = kit.Preview{Text: "kelso could not prepare this write: " + unplannedText(unplanned.Err) +
				". Approving it runs it, and it fails the same way unless the item changes first."}
		}
		pv.RiskNotes = append(pv.RiskNotes, unboundNotes(b.Absent)...)
		h.Preview = r.maskPreview(ctx, pv)
	}
	if len(r.stages) > 0 {
		approvals.UploadHold(&h)
		h.Preview = r.maskPreview(ctx, h.Preview) // the notes quote the file's name
		h.Descriptor = r.maskStage(ctx, h.Descriptor)
	}
	h.Origin, h.Scopes, h.TiedHistory = r.origin(), r.def.Scopes, r.def.TiedHistory
	a, err := p.cfg.Approvals.Hold(ctx, h)
	if err != nil {
		return core.Approval{}, err
	}
	for _, st := range r.stages {
		if err := p.cfg.Stages.Bind(ctx, r.pr.Workspace, st, r.call, a.ExpiresAt); err != nil {
			return core.Approval{}, err
		}
	}
	return a, nil
}

// longReadNote tells the approver of a long read what the approval holds for (core.LongReadLasts).
const longReadNote = "one approval for the whole read: it also covers the pages after the first one, each a call of its own, " +
	"until the read ends, for at most 24 hours"

// holdLongRead makes h the approval of a whole read: the approver sees how far back it goes, and signs that. While the
// connection's account isn't known, it is the approval of one page: nothing could show that the next one is of the same account.
func (r *run) holdLongRead(ctx context.Context, h *core.HoldRequest) error {
	if r.p.cfg.Planner == nil {
		return kelso.New(problem.Internal, "a long read without its preview")
	}
	pv, err := r.p.cfg.Planner.Preview(ctx, r.pr, r.def, r.op, r.input)
	if err != nil {
		return err
	}
	if h.LongRead = r.desc.Connection.AccountKey != ""; h.LongRead {
		pv.RiskNotes = append(pv.RiskNotes, longReadNote)
	}
	h.Bind, h.Preview = pv.Names, r.maskPreview(ctx, pv)
	return nil
}

// maskStage returns d with its staged file's name and text preview run through the content filter, as every
// preview is (maskPreview): the approval card shows them, and the stage's own screening knows only the built-in
// secret and auth-link detectors, not the workspace's rules and locks. The call itself keeps the stage's facts.
func (r *run) maskStage(ctx context.Context, d core.Descriptor) core.Descriptor {
	staged := d.File.Staged()
	if len(staged) == 0 {
		return d
	}
	masked := make([]*core.StageFacts, len(staged))
	for i, x := range staged {
		m := r.maskPreview(ctx, kit.Preview{Before: x.Name, Text: x.Preview})
		st := *x
		st.Name, st.Preview = m.Before, m.Text
		if st.Name == "" && x.Name != "" {
			st.Name = "[kelso:withheld]"
		}
		masked[i] = &st
	}
	f := *d.File
	f.Stage, f.More = masked[0], masked[1:]
	if len(f.More) == 0 {
		f.More = nil
	}
	d.File = &f
	return d
}

// unboundNotes names declared bind fields no planned request carries (a channel or page that only a later request
// of a multi-request write names, after an upload URL or a created object), so the approver sees which values the
// broker's binding doesn't check and what holds them instead: the approved input is sealed under the descriptor hash
// and the gateway runs and signs exactly that.
func unboundNotes(absent []string) []string {
	out := make([]string, 0, len(absent))
	for _, f := range absent {
		out = append(out, UnboundNotePrefix+UnboundNote(f))
	}
	return out
}

// UnboundNotePrefix starts the card's note on a bind field no planned request carries.
const UnboundNotePrefix = "not in the signed binding: "

// UnboundNote is the rest of that note for field f. The field may be checked by a declared read (a Jira issue's
// project, a Notion page's database) rather than sent at all, or sent by a later request (an upload's channel), so
// the note says only what holds: the broker can't check it, and the approved input can't change.
func UnboundNote(f string) string {
	return f + " isn't in the request the broker checks; kelso runs only the input approved here, so it can't change"
}

// maskPreview runs the preview through the content filter, so an approver never sees more than a response would
// show (08 Delivery: the preview is masked like the requester's responses).
func (r *run) maskPreview(ctx context.Context, pv kit.Preview) kit.Preview {
	b, err := json.Marshal(pv)
	if err != nil {
		return kit.Preview{}
	}
	fm := &manifest.ContentMap{FreeText: []string{"before", "after", "text", "risk_notes[*]"}}
	conn, err := r.filterConnection(ctx)
	if err != nil {
		return kit.Preview{Text: "[kelso:withheld filter-unavailable]"}
	}
	out, _ := r.p.cfg.Filter.FilterResponse(core.WithScreening(ctx, r.pr.Workspace), conn, r.screenOp(), *fm, b)
	var masked kit.Preview
	if err := json.Unmarshal(out.JSON, &masked); err != nil {
		return kit.Preview{Text: "[kelso:withheld filter-unavailable]"}
	}
	return masked
}

func (r *run) screenOp() screen.Op {
	return screen.Op{ID: r.def.Op.ID, Version: r.def.Op.Version, PrincipalKind: string(r.pr.Kind), Roles: r.pr.Roles,
		App: r.pr.App, Of: r.pr.Of()}
}

func (r *run) filterConnection(ctx context.Context) (screen.Connection, error) {
	return r.p.filterConnection(ctx, r.pr, r.def)
}

// using has the run counted as use of its caller's access when its first order is signed. What kelso does by itself with
// that access isn't: a renewal or the end of a kept item, which would keep the access alive with nobody behind it, and the
// listing before a tool call, which may still be refused or wait for an approval.
func (r *run) using(ctx context.Context) context.Context {
	if r.p.cfg.Used == nil || r.renewal != nil || r.forCall {
		return ctx
	}
	return accessuse.WhenSigned(ctx, func(ctx context.Context) { r.p.cfg.Used(ctx, r.pr) })
}

// connectionNow is the connection of a running call as the catalog has it now for its caller, d.Principal: they still see it, it
// is active and the call may still run on it.
func (p *Pipeline) connectionNow(ctx context.Context, d core.Descriptor) (core.ConnectionRef, error) {
	con := string(d.Connection.ID)
	if d.Tier == core.TierMCP {
		return p.cfg.RawConnections.RawConnection(ctx, d.Principal, con, manifest.ToolOp)
	}
	if grantOp, _, raw := grantOpOf(d.Tier); raw {
		return p.cfg.RawConnections.RawConnection(ctx, d.Principal, con, grantOp)
	}
	def, _, err := p.cfg.Catalog.Resolve(ctx, d.Principal, con, d.Op.ID, d.Op.Version)
	return def.Connection, err
}

// judged is ctx for the run of the call, whose every order is signed only if the call would still be allowed. What kelso does by
// itself with a kept item isn't judged: it follows what was recorded before. Nor is a listing of tools, one order right after
// its own decision: a tool call makes it for an agent that may not list, and an administrator needs no ops:read for it.
// A call at a browser provider has the judge its caller gave it, or none (browser.go judgedByCaller).
func (r *run) judged(ctx context.Context) context.Context {
	caller, may := func(ctx context.Context) (core.Principal, error) { return r.p.cfg.Stands(ctx, r.desc) }, r.judge
	switch {
	case r.browser != nil:
		return r.judgedByCaller(ctx)
	case r.renewal != nil || r.p.cfg.Stands == nil || r.desc.Tier == core.TierMCP && r.shape != nil:
		return ctx
	case r.again != nil:
		caller = func(ctx context.Context) (core.Principal, error) { return r.again(ctx, r.p.connectionNow) }
		may = func(ctx context.Context) error {
			_, err := caller(ctx)
			if err == nil && r.desc.Tier == core.TierMCP {
				err = r.toolsOpenNow(ctx)
			}
			return err
		}
	}
	return core.WithJudge(ctx, core.Judge{May: may, Caller: caller, Stopped: func(err error) { r.stopped.Store(asKelso(err)) }})
}

// judge judges a running call that needed no approval by what holds now, but by the taint it was decided with: its input was
// fixed before, so what another call of the session has read since can't have steered it.
func (r *run) judge(ctx context.Context) error {
	d := r.desc
	now, err := r.p.cfg.Stands(ctx, d)
	if err != nil {
		return err
	}
	d.Principal, d.Now = now, r.p.cfg.Clock.Now()
	if d.Connection, err = r.p.connectionNow(ctx, d); err != nil {
		return err
	}
	if d.Tier == core.TierMCP {
		// What counts as a known tool may have changed too, while the call listed the tools. The access is asked again, as
		// another class may need another scope.
		if d, err = r.toolNow(ctx, d); err != nil {
			return err
		}
		if d.Principal, err = r.p.cfg.Stands(ctx, d); err != nil {
			return err
		}
	}
	dec := r.p.cfg.Policy.Decide(ctx, d, core.DecisionContext{Latest: true, KeepTaint: true})
	if r.covered && needsApproval(dec) {
		if dec, _, err = r.coversPage(ctx, d, dec, true); err != nil {
			return err
		}
	}
	switch ask := needsApproval(dec); {
	case dec.Outcome == core.OutcomeAllow, ask && r.noWrite: // its plan found nothing to approve
		return nil
	case ask:
		ke := core.Denial(dec)
		ke.Detail = "the policy changed while the call ran, and it needs an approval now; call again to ask for it"
		if r.covered {
			ke.Detail = "the approval of this read doesn't hold for the page any more; call again to ask for a new one"
		}
		return ke
	}
	return core.Denial(dec)
}

// execute runs steps 7 to 12 of an allowed call.
func (r *run) execute(ctx context.Context, rr core.RunRequest) (CallResponse, error) {
	p := r.p
	r.enter(StepExecute)
	start := p.cfg.Clock.Now()
	// One record of the cursors this call mints (pkg/issued), shared by the run and the screening below: the
	// screening layers leave a page's next alone only when the kit sealed it in this call.
	ctx = issued.WithMinted(ctx)
	if rr.Op != nil && r.def.Keep != nil {
		rr.Tentative = func(fields json.RawMessage) error { return r.tentative(ctx, fields) }
		rr.Retract = func() error { return r.retract(ctx) }
	}
	defer r.recordStart(&rr)()
	runCtx := r.using(r.judged(ctx))
	if !r.answerBy.IsZero() {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithDeadline(runCtx, r.answerBy)
		defer cancel()
	}
	runCtx = r.serviceContext(runCtx, rr)
	res, err := p.cfg.Runtime.Run(runCtx, rr)
	if res.ServiceQuestion != nil {
		held, holdErr := r.holdService(ctx, rr, res)
		if holdErr == nil {
			return held, nil
		}
		earlier := len(res.Grants) > 1
		if err = serviceRunError(holdErr); !res.ServiceQuestion.Pending.Live {
			err = core.Unanswered(err, earlier)
		} else {
			err = core.UnansweredLive(err)
		}
		r.p.dropQuestion(r.desc.Workspace, res.ServiceQuestion.Broker, res.ServiceQuestion.Run, res.ServiceQuestion.Pending.Continuation)
	}
	if r.service != nil && r.service.claim != nil && r.service.claim.Recover && err != nil {
		// The service's own answer stands. Kelso's or the broker's error says nothing of the answer that may have been sent,
		// nor does one of connector code that never came to it.
		if _, answered := errors.AsType[*kit.Error](err); !answered || r.service.flow.Journal.Finish() != nil {
			err = recovered(err)
		}
	}
	err = serviceRunError(err)
	if r.unsent() {
		err = r.unanswered(err, res)
	}
	res.File = auditedFile(res.File, "") // until the screening says what is delivered
	if err != nil {
		return CallResponse{}, r.refuseAfterSend(ctx, r.countsAs(r.toolChanged(err)), res)
	}
	r.way = res.KeptWay
	r.enter(StepShape)
	out := res.Output
	if len(out) == 0 {
		out = json.RawMessage("null")
	}
	if r.browser != nil {
		return r.browserDone(ctx, out, res, start)
	}
	if r.shape != nil {
		if out, err = r.shape(out); err != nil {
			return CallResponse{}, r.failAfterAnswer(ctx, err, res)
		}
	}
	r.enter(StepScreen)
	opts := ScreenOpts{Unscreened: res.Unscreened}
	if isRaw(r.desc.Tier) {
		var c *manifest.ContentMap
		if rr.Raw != nil {
			c = rr.Raw.Content
		}
		opts.FieldMap = rawFieldMap(c)
	}
	if r.desc.Tier == core.TierMCP {
		opts.FieldMap = mcpResultFieldMap()
		if r.shape != nil { // a listing: definitions, which carry no resources
			opts.FieldMap = mcpFieldMap()
		}
	}
	// Before the content goes: a tool's error is one whatever the caller may read of it.
	toolFailed := r.desc.Tier == core.TierMCP && r.shape == nil && mcpToolFailed(out)
	out, left := r.leaveOut(ctx, out, rr.Raw)
	if left != nil && r.desc.Tier != core.TierOp {
		opts.Unscreened = nil // the bytes it names are left out
	}
	scr, err := p.ScreenItems(ctx, r.pr, core.SessionRef{ID: r.pr.Session, Taint: taintOf(r.desc)}, r.def, out, opts)
	if err != nil {
		return CallResponse{}, r.failAfterAnswer(ctx, err, res)
	}
	if left != nil {
		r.hidErrors = left.failed
		left.mark(&scr)
	}
	res.File = auditedFile(res.File, shownDigest(scr.Output))
	r.enter(StepWrap)
	if r.wrap != nil {
		if scr.Output, err = r.wrap(scr.Output); err != nil {
			return CallResponse{}, r.failAfterAnswer(ctx, err, res)
		}
	}
	sc := scr.Screening
	if isRaw(r.desc.Tier) {
		scr.Output = rawBinaryWithheld(scr.Output)
	}
	status := StatusOK
	if toolFailed || r.desc.Tier == core.TierMCP && r.shape == nil && mcpToolFailed(scr.Output) {
		status = StatusToolError
	}
	r.enter(StepLog)
	entry := r.entry(core.AuditCall, "call.completed")
	f := entry.Fields
	r.addExecution(f, res)
	if rr.NoWrite {
		f["no_write"] = true // run without an approval: its plan found nothing to write (RunRequest.NoWrite)
	}
	result := map[string]any{"status": status, "http": res.Status, "bytes_out": len(scr.Output),
		"ms": p.cfg.Clock.Now().Sub(start).Milliseconds()}
	addLast(result, res)
	f["result"] = result
	f["screening"] = map[string]any{"fields": len(sc.Fields), "withheld": len(scr.Withheld),
		"markers": scr.Markers, "pipeline": sc.Pipeline}
	if left != nil {
		f["answer"] = map[string]any{"left_out": left.paths, "reads": left.reads, "rules": left.rules}
	}
	// The broker ran the call: its entry is written even when the caller has gone meanwhile (a client timeout), or
	// the receipt would have no entry, which reconcile reads as an execution the gateway hid. The write is bounded
	// (audit.Ran), so a stalled database doesn't hold the request, or the shutdown, forever.
	record := func(ctx context.Context, q *store.Queries) error {
		if len(scr.Withheld) > 0 && p.cfg.Withheld != nil && r.pr.Session != "" {
			if err := p.cfg.Withheld.Put(ctx, q, r.pr.Workspace, core.WithheldOwner{Session: r.pr.Session, Call: r.call, Connection: r.def.Connection.ID,
				Way: res.KeptWay}, r.origin(), scr.Withheld); err != nil {
				return err
			}
		}
		if p.cfg.Writes != nil {
			if err := p.cfg.Writes.RecordWrite(ctx, q, r.call, r.desc); err != nil {
				return err
			}
		}
		if err := r.recordOK(ctx, q); err != nil {
			return err
		}
		if err := r.recordKeeps(ctx, q, res.Output); err != nil { // keep.go
			return err
		}
		if r.def.LongRead && r.read != "" && lastPage(res.Output) {
			if err := p.cfg.Approvals.EndRead(ctx, q, r.read, r.pr); err != nil {
				return err
			}
		}
		return p.cfg.Audit.Append(ctx, q, entry)
	}
	resp := CallResponse{ActingUser: r.pr.ActingUser, Call: r.call, Status: status, Output: scr.Output, Screening: &sc, Decision: r.decision, DH: r.dh}
	err = audit.Ran(r.kept(ctx), r.pr.Workspace, entry.Kind, func(ctx context.Context) error {
		return r.end(ctx, resp, nil, func(q *store.Queries) error { return record(ctx, q) })
	})
	if err != nil {
		// The call ran but can't be logged: fail closed for the caller (02 rule 3), with the call id.
		ke := r.afterAnswer(err, res)
		ke.Call, ke.Sent = string(r.call), true
		return CallResponse{}, ke
	}
	if err := r.ended(); err != nil {
		return CallResponse{}, err
	}
	r.enter(StepEmit)
	r.emit(ctx, Event{Type: "call.completed"})
	return resp, nil
}

// lastPage reports whether a long read's output is its last page.
func lastPage(out json.RawMessage) bool {
	var page struct {
		Next string `json:"next"`
	}
	return json.Unmarshal(out, &page) == nil && page.Next == ""
}

func taintOf(d core.Descriptor) core.Taint {
	if d.Session.Taint == "" {
		return core.TaintNone
	}
	return d.Session.Taint
}

func (r *run) emit(ctx context.Context, e Event) {
	if r.p.cfg.Emitter == nil {
		return
	}
	e.Workspace, e.Call, e.Connection = r.pr.Workspace, r.call, r.def.Connection.ID
	if r.def.Op.ID != "" {
		e.Op = opName(r.def.Op)
	}
	r.p.cfg.Emitter.Emit(ctx, e)
}

// opTier is how the call's entry names its op and tier. For a raw request and a vendor tool the op is what audit
// reconciliation reads as the receipt's tier (pkg/tlog EntryOp).
func (r *run) opTier() (op, tier string) {
	switch {
	case isRaw(r.desc.Tier):
		return r.def.Op.ID, string(r.desc.Tier)
	case r.desc.Tier == core.TierMCP:
		return manifest.ToolOp, string(core.TierMCP)
	}
	return opName(r.def.Op), string(core.TierOp)
}

// entry builds the common part of an audit entry for this call (12 Entry shape).
func (r *run) entry(kind core.AuditKind, event string) core.AuditEntry {
	f := map[string]any{"call": string(r.call), "chain": audit.ChainField(r.pr.Chain)}
	if r.pr.ActingUser != nil {
		f["acting_user"] = r.pr.ActingUser
	}
	audit.AddAccess(f, r.pr.Access)
	if r.pr.Session != "" {
		f["session"] = string(r.pr.Session)
	}
	if r.pr.ClientID != "" {
		f["client_id"] = r.pr.ClientID
	}
	o := r.origin()
	if o.Consumer == "" {
		o.Consumer = r.pr.Consumer()
	}
	audit.AddOrigin(f, o)
	if r.def.Connection.ID != "" {
		f["connection"] = string(r.def.Connection.ID)
		f["connector"] = r.def.Connection.Connector
		f["op"], f["tier"] = r.opTier()
		f["use"] = string(r.pr.Use())
		if isRaw(r.desc.Tier) {
			r.rawFields(f)
		}
		if r.desc.Tier == core.TierMCP {
			r.mcpFields(f)
		}
	}
	if r.summary != "" {
		f["summary"] = r.summary
	}
	if r.dh != ([32]byte{}) {
		f["args_hash"] = hex.EncodeToString(r.dh[:])
	}
	if r.decided {
		f["decision"] = decisionField(r.decision)
	}
	if r.approval != "" {
		f["approval"] = string(r.approval)
	}
	if r.covered {
		f["read_approval"] = string(r.read)
	}
	if rn := r.renewal; rn != nil { // a renewal the keeper ran (keep.go): whose item it keeps
		f["renewal"] = map[string]any{"creator_chain": rn.Chain, "upkeep": true} // the gateway's own work, for nobody
		if r.ending {
			f["renewal"] = map[string]any{"creator_chain": rn.Chain, "ended": true}
		}
	}
	if r.browser != nil {
		r.browserFields(f)
	}
	if fd := r.desc.File; fd != nil && fd.Direction == core.FileUpload && fd.Stage != nil {
		// UP (25 Audit): the staged file by stage, hash and size; the name is on its file.staged entry. An upload
		// of several files lists each the same way under files.
		f["file"] = map[string]any{"direction": core.FileUpload, "stage": string(fd.Stage.ID),
			"sha256": fd.Stage.SHA256, "size": fd.Stage.Size, "class": string(fd.Stage.Class),
			"type_sniffed": fd.Stage.Sniffed, "findings": fd.Findings}
		if len(fd.More) > 0 {
			var files []map[string]any
			for _, x := range fd.Staged() {
				files = append(files, map[string]any{"stage": string(x.ID), "sha256": x.SHA256, "size": x.Size,
					"class": string(x.Class), "type_sniffed": x.Sniffed})
			}
			f["file"].(map[string]any)["files"] = files
		}
	}
	e := core.AuditEntry{Workspace: r.pr.Workspace, Kind: kind, Event: event, Time: r.p.cfg.Clock.Now(), Fields: f}
	if r.start != nil {
		e.ID = r.start.EntryID()
	}
	return e
}

func (r *run) addExecution(f map[string]any, res core.RunResult) {
	if res.File != nil { // a download op's file object (25 Audit)
		f["file"] = res.File
	}
	if up, ok := f["file"].(map[string]any); ok && len(res.UploadHosts) > 0 {
		// The host of every upload step, as each step's receipt v3 names it (25 Uploads, Audit).
		up["hosts"] = res.UploadHosts
	}
	if res.Broker != "" {
		f["broker"] = string(res.Broker)
	}
	if res.Way != "" {
		f["way"] = res.Way
	}
	if len(res.Grants) > 0 {
		f["grant"] = hex.EncodeToString(res.Grants[len(res.Grants)-1])
		if len(res.Grants) > 1 {
			gs := make([]string, len(res.Grants))
			for i, g := range res.Grants {
				gs[i] = hex.EncodeToString(g)
			}
			f["grants"] = gs
		}
	}
	// receipt is the last grant's own receipt, absent when it never came back (a dropped tunnel): reconcile reads it
	// as the claim about the last grant. receipts lists every receipt received, in grant order.
	var rs []string
	for _, x := range res.Receipts {
		if x != nil {
			rs = append(rs, hex.EncodeToString(x))
		}
	}
	if n := len(res.Receipts); n > 0 && res.Receipts[n-1] != nil {
		f["receipt"] = hex.EncodeToString(res.Receipts[n-1])
	}
	if len(rs) > 1 || len(rs) == 1 && f["receipt"] == nil {
		f["receipts"] = rs
	}
	audit.AddExecution(f, res.Consumer, res.Openings)
}

func decisionField(d core.Decision) map[string]any {
	rules := d.Rules
	if rules == nil {
		rules = []string{}
	}
	m := map[string]any{"outcome": string(d.Outcome), "rules": rules, "floor": d.Floor, "taint": string(d.Taint)}
	if d.PolicyVersion != ([32]byte{}) {
		m["policy"] = hex.EncodeToString(d.PolicyVersion[:])
	}
	if d.Relaxed {
		m["relaxed"] = true
	}
	if len(d.DecidedAs) > 0 {
		m["decided_as"] = d.DecidedAs
	}
	return m
}

func (r *run) logDryRun(ctx context.Context) error {
	e := r.entry(core.AuditCall, "call.dry_run")
	e.Fields["result"] = map[string]any{"status": StatusDryRun}
	return r.p.cfg.Tx(ctx, r.pr.Workspace, func(q *store.Queries) error { return r.p.cfg.Audit.Append(ctx, q, e) })
}

// refuse logs a refusal before any request was sent, also when the caller has gone, and returns the typed error with
// the call id.
func (r *run) refuse(ctx context.Context, err error) error {
	ke := asKelso(err)
	ke.Call = string(r.call)
	// Sent: another run failed on the way to this one (a listing of the MCP server's tools).
	if ke.Reached = kelso.ReachedNo; ke.Sent {
		ke.Reached = kelso.ReachedUnknown
	}
	if r.approval != "" {
		ke.Approval = string(r.approval)
	}
	if r.pr.Workspace == "" {
		return ke // no workspace to log into: the HTTP layer logs unauthenticated requests
	}
	e := r.entry(core.AuditRefusal, "call.refused")
	e.Fields["refusal"] = refusalField(ke, r.step)
	if lerr := audit.Refused(ctx, r.pr.Workspace, e.Kind, func(ctx context.Context) error {
		return r.end(ctx, CallResponse{}, ke, func(q *store.Queries) error { return r.logRefusal(ctx, q, e, ke, false) })
	}); lerr != nil {
		if r.p.cfg.OnAuditError != nil {
			r.p.cfg.OnAuditError(lerr)
		}
		return ke
	}
	if err := r.ended(); err != nil {
		return err
	}
	return ke
}

// addLast adds what a mail run's entry says of its last grant (tlog CallEntry.Calls): answered, a verb the server
// answered (an IMAP answer has no status code); last, the outcome of one it didn't answer, which the call's own status
// may not be (a send succeeds when the broker refused the append of its sent copy).
func addLast(result map[string]any, res core.RunResult) {
	if res.Answered {
		result["answered"] = true
	}
	if res.Last != "" {
		result["last"] = res.Last
	}
}

// afterAnswer is the error of a call whose current step failed with err after the service answered. The step's code is
// not the call's result: a not_found of the gateway's own (a work session that ended) would say the target doesn't
// exist. A write is unknown_outcome, whatever failed: the service may have done it, and any other code invites a second
// try. A read keeps the step's code, but for not_found, and so does a raw write that the service refused.
func (r *run) afterAnswer(err error, res core.RunResult) *kelso.Error {
	if r.p.cfg.OnLateError != nil {
		r.p.cfg.OnLateError(r.call, r.step, err)
	}
	if len(res.Grants) > 0 && !r.isRead() && !r.rawRefused(res.Status) {
		if no := r.stopped.Load(); no != nil {
			why := "the call was no longer allowed (" + string(no.Code) + ")"
			if no.Code == problem.Transient {
				why = "kelso couldn't check whether the call was still allowed"
			}
			return kelso.Wrap(problem.UnknownOutcome, err, "the service answered a first request of the call, and the rest was not sent: "+
				why+"; check at the service before trying again")
		}
		return kelso.Wrap(problem.UnknownOutcome, err,
			"the service answered, but kelso could not finish the call; check at the service before trying again")
	}
	ke := asKelso(err)
	if ke.Code == problem.NotFound {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return ke
}

// isRead reports whether the call is known to change nothing.
func (r *run) isRead() bool { return r.desc.Op != nil && r.desc.Op.Kind == manifest.KindRead }

// rawRefused reports whether the service refused the call's raw request, its only one, with status: a 4xx, but for a
// 408, after which it may still act.
func (r *run) rawRefused(status int) bool {
	return (r.desc.Tier == core.TierHTTP || r.desc.Tier == core.TierGraphQL) &&
		status >= 400 && status <= 499 && status != http.StatusRequestTimeout
}

// failAfterAnswer logs and returns the failure of a step after the run (afterAnswer).
func (r *run) failAfterAnswer(ctx context.Context, err error, res core.RunResult) error {
	return r.logFailed(ctx, r.afterAnswer(err, res), res, asKelso(err))
}

// refuseAfterSend logs a failed execution: requests may have reached the broker, so the entry carries what was
// sent (grants, receipts) and the error. A write that kelso broke off after the service answered it (BrokenOff) is a later
// step's failure, whatever its code, and so is, after any request went out, a not_found that is neither the service's nor the
// connector's (Gone), such as a declared read the token's op constraints don't allow.
func (r *run) refuseAfterSend(ctx context.Context, err error, res core.RunResult) error {
	if ke := asKelso(err); ke.Unanswered {
		return r.logFailed(ctx, ke, res, nil)
	}
	if res.BrokenOff || (kelso.CodeOf(err) == problem.NotFound && !Gone(err) && len(res.Grants) > 0) {
		return r.failAfterAnswer(ctx, err, res)
	}
	return r.logFailed(ctx, asKelso(err), res, nil)
}

// logFailed logs the failed execution ke. late is the error of the step that failed after the service answered, nil
// when the execution itself failed.
func (r *run) logFailed(ctx context.Context, ke *kelso.Error, res core.RunResult, late *kelso.Error) error {
	// Sent when a grant was issued for a request (the entry is call.failed): it may have reached the service.
	ke.Call, ke.Sent = string(r.call), len(res.Grants) > 0
	if ke.Reached = kelso.ReachedUnknown; res.NothingSent {
		ke.Reached = kelso.ReachedNo
	}
	if r.approval != "" {
		ke.Approval = string(r.approval)
	}
	failed := r.step
	r.enter(StepLog)
	kind, event := core.AuditRefusal, "call.refused"
	if len(res.Grants) > 0 {
		kind, event = core.AuditCall, "call.failed"
	}
	e := r.entry(kind, event)
	r.addExecution(e.Fields, res)
	refusal := refusalField(ke, failed)
	status := "failed"
	switch {
	case late != nil:
		// The service answered: "failed" with its status, as the receipt says, whatever the caller is told.
		refusal["cause"] = string(late.Code)
		if late.Refusal != "" {
			refusal["broker"] = late.Refusal
		}
	case ke.Code == problem.UnknownOutcome:
		status = "unknown"
	}
	e.Fields["refusal"] = refusal
	result := map[string]any{"status": status, "http": res.Status}
	addLast(result, res)
	if late != nil && late.Refusal != "" && !res.Answered && res.Last == "" {
		// The broker ended the last grant, not the service. Reconciliation tells how from the code, which here is the
		// caller's, not the broker's.
		result["last"] = "refused"
		if late.Code == problem.Transient {
			result["last"] = "failed"
		}
	}
	e.Fields["result"] = result
	// Requests may have run: the entry is written even when the caller has gone (a client timeout, which is often
	// why the call failed), or their receipts would have no entry. The write is bounded (audit.Ran).
	record := audit.Ran
	if kind == core.AuditRefusal {
		record = audit.Refused // nothing was sent: it takes no turn from a call that ran
	}
	if lerr := record(r.kept(ctx), r.pr.Workspace, e.Kind, func(ctx context.Context) error {
		return r.end(ctx, CallResponse{}, ke, func(q *store.Queries) error {
			if err := r.dropGone(ctx, q, ke); err != nil { // keep.go: the item an unkeep op ends is gone
				return err
			}
			return r.logRefusal(ctx, q, e, ke, true)
		})
	}); lerr != nil {
		if r.p.cfg.OnAuditError != nil {
			r.p.cfg.OnAuditError(lerr)
		}
		return ke
	}
	if err := r.ended(); err != nil {
		return err
	}
	return ke
}

func refusalField(e *kelso.Error, step Step) map[string]any {
	m := map[string]any{"code": string(e.Code), "step": string(step)}
	if e.Rule != "" {
		m["rule"] = e.Rule
	}
	if e.Refusal != "" {
		m["broker"] = e.Refusal
	}
	// Only what the caller is told too: a rule kept from them has no layer here either, since they may read this entry.
	if d := e.DecidedBy(); d != nil {
		m["layer"] = string(d.Layer)
	}
	return m
}

// asKelso returns err as a *kelso.Error (a copy, so the caller's error isn't mutated), internal when it isn't one.
func asKelso(err error) *kelso.Error {
	var ke *kelso.Error
	if errors.As(err, &ke) {
		c := *ke
		return &c
	}
	return kelso.Wrap(problem.Internal, err, "")
}

func opName(o core.OpRef) string { return o.ID + "@" + strconv.Itoa(o.Version) }

func parseOpRef(s string) (string, int, error) {
	if s == "" || len(s) > 200 {
		return "", 0, kelso.New(problem.InvalidInput, "op")
	}
	id, v, has := cutLast(s, '@')
	if !has {
		return s, 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 1<<16 || id == "" {
		return "", 0, kelso.New(problem.InvalidInput, "op")
	}
	return id, n, nil
}

func cutLast(s string, c byte) (string, string, bool) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == c {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// DefaultFilterConnection is the content-filter configuration of a connection without configured data rules: the
// filter's default rules and the mailbox partition from the pinned account. Locks come only from the policy.
func DefaultFilterConnection(c core.ConnectionRef, account string) screen.Connection {
	sc := screen.Connection{ID: string(c.ID), Label: c.Label, Connector: c.Connector, Shared: c.Scope == "shared", Mode: "enforce"}
	if account != "" {
		sc.Partition = map[string]string{"mailbox": account}
	}
	return sc
}

func dhOf(wsp core.WorkspaceID, def core.OpDef, input json.RawMessage) ([]byte, error) {
	return grant.DescriptorHash(string(wsp), string(def.Connection.ID), opName(def.Op), input)
}
