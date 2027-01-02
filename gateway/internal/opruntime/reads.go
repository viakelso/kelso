package opruntime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tlog"
)

// Declared reads (connectors/kit read.go, pkg/manifest reads.go).
//
// Op code reads the service before the policy decision (a canonicaliser resolving an alias to a stable id), while a
// write is held (the current state its preview shows, the reads Plan answers on the way to the write) and before a
// write (a check in Run) with kit.Read. The runtime sends each declared read as a separate execution of a read op:
//
//   - the read op must be listed in the calling op's manifest reads and be a read op with risk 1, no effects and
//     read routes (manifest.DeclaredRead), and the request one of its routes (kit.Prepare against it): a connector
//     can't reach any other route through a declared read, and never a write route;
//   - it runs under the caller's connection and chain (the broker applies the connection's ceiling, its access mode
//     and, for a personal connection, its root principal), only for a caller holding ops:read whose token
//     constraints allow the read op, at most MaxReadsPerRun per Describe, Preview, Plan or Run, within the rate
//     limit per workspace, connection and chain root (an agent's child sessions and tokens share their root's bucket);
//   - it is decided by policy as a call of the read op by the caller would be (Config.Authorize: the catalog's
//     visibility, the read op's Describe with the session's taint, the outbound checks and the policy engine's
//     rules, modes, floor and masking guard); anything but allow refuses it, since a declared read can't be held.
//     kit.ReadOp is decided on its input; kit.Read on the input made of the request's path parameters (named as the
//     route's placeholders, typed by the read op's input schema), and only if the request is exactly the one the
//     read op's own code builds for that input (bound: no query, body or header beyond it), so a read op whose
//     input isn't its route's parameters is read with kit.ReadOp;
//   - a preview reads content only with kit.ReadOp: a raw kit.Read in a preview is refused;
//   - its grant names the read op and class read, carries the call's id and a decision "allow" with the rule
//     kelso.read.<purpose> and an all-zero policy hash: policy decided the read (Config.Authorize) before the grant
//     was signed, but that decision is the gateway's check of the read, not the call's decision, which isn't made
//     yet (lookup) or covers the write; the grant doesn't claim a policy version for it. Its request hash is its
//     own, so it is never part of the call's plan, and a wire: single write's rh is the write's;
//   - every declared read is audited (Config.Audit) as its own entry: "call.read" with the grant and receipt, so
//     reconciliation matches its receipt, or "call.read_refused" when the runtime refused it before sending. A
//     read whose entry can't be appended fails closed and its answer is not used;
//   - its answer goes back to op code only. A canonicaliser's result becomes a canonical target; a preview reaches
//     the approver through the pipeline's content filter (pipeline maskPreview). kit.ReadOp runs the read op itself
//     (its requests are declared reads of it) and, for a preview, screens its output as that op's output
//     (Config.Screen: its field map and the connection's data rules) before op code sees it. Plan's and Run's reads
//     are not screened or observed for taint as the read op: they are what op code decides on (the plan is the
//     write Run will send), and whatever of them Run returns is screened as the calling op's output.
//
// Failures fail closed: a failed lookup refuses the call with target_unresolved, a failed preview read (or a read
// Plan needed) with upstream_error "the preview could not read the current state". "Failed" includes a non-2xx
// answer. Without Config.Audit, declared reads are off and fail the same way.

// Declared-read limits.
const (
	// MaxReadsPerRun bounds the declared reads one Describe, Preview, Plan or Run may send.
	MaxReadsPerRun = 8
	// DefaultReadRate and DefaultReadBurst are the declared-read rate limit per workspace, connection and chain root: a
	// token bucket refilled at DefaultReadRate per second, holding at most DefaultReadBurst. One person's agents
	// (sending many held calls, minting child sessions or tokens) share one bucket and can't spend another person's
	// reads, so another user's approved run still reads.
	DefaultReadRate  = 5
	DefaultReadBurst = 20
)

// Purposes of a declared read, as its audit entry and its grant's rule name them.
const (
	PurposeLookup  = "lookup"  // Describe: canonicalisers, before the policy decision
	PurposePreview = "preview" // Preview of a held write; op reads (kit.ReadOp) are screened
	PurposePlan    = "plan"    // Plan of a held write: what Run would read, unscreened, so the plan is Run's
	PurposeCheck   = "check"   // Run: a check before a write
	PurposeTrust   = "trust"   // the content filter: an author's permission on an item's container (trust.go)
)

// Audit events of declared reads.
const (
	EventRead        = "call.read"
	EventReadRefused = "call.read_refused"
)

// ReadScreen screens the output of a declared op read made for a preview (kit.ReadOp) as the output of a call of
// that op on the connection would be screened: its field map and the connection's data rules, for the principal.
// *pipeline.Pipeline implements it (ScreenRead).
type ReadScreen interface {
	ScreenRead(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, out json.RawMessage) (json.RawMessage, error)
}

// ReadScreenFunc adapts a function to ReadScreen (the gateway wires the pipeline, built after the runtime).
type ReadScreenFunc func(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, out json.RawMessage) (json.RawMessage, error)

// ScreenRead implements ReadScreen.
func (f ReadScreenFunc) ScreenRead(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, out json.RawMessage) (json.RawMessage, error) {
	return f(ctx, p, con, opID, version, out)
}

// ReadAuthorizer decides a declared read by policy as a call of the read op opID@version on connection con by p with
// input would be decided, and returns nil only when that call would be allowed outright. *pipeline.Pipeline
// implements it (AuthorizeRead). Its error says why (policy_denied, taint_denied, masking_required, not_found,
// invalid_input, ...); the runtime audits the code and rule and returns op code only a fixed policy_denied.
type ReadAuthorizer interface {
	AuthorizeRead(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, input json.RawMessage) error
}

// ReadAuthorizerFunc adapts a function to ReadAuthorizer.
type ReadAuthorizerFunc func(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, input json.RawMessage) error

// AuthorizeRead implements ReadAuthorizer.
func (f ReadAuthorizerFunc) AuthorizeRead(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, input json.RawMessage) error {
	return f(ctx, p, con, opID, version, input)
}

// AuditFunc appends one audit entry in its own transaction. The gateway wires its audit log
// (store.WithWorkspace around core.AuditLog.Append).
type AuditFunc func(ctx context.Context, e core.AuditEntry) error

// ReadRate configures the declared-read rate limit; zero fields take the defaults.
type ReadRate struct {
	PerSecond float64
	Burst     int
}

// Refusals of a call whose declared reads failed. New values each time: the pipeline annotates the error it
// returns.
//
// A failed lookup says which read op failed and which layer refused it (readFailure), so a caller can tell a
// missing ops:read or token constraint, a policy refusal, the broker (ceiling, credential) and the service's answer
// apart. It names no rule, no ceiling content and no service content: the caller learns only which of its own
// layers to look at, and the audit entry (call.read_refused or call.read) holds the rest. A lookup refused by the
// read rate limit, at the gateway or the broker, is rate_limited with its retry delay, so a client backs off.
func errLookupFailed(f *readFailure) *kelso.Error {
	const unresolved = "a target could not be resolved"
	if f == nil {
		return kelso.New(problem.TargetUnresolved, unresolved)
	}
	if f.final != nil {
		return f.final
	}
	if f.rate {
		return &kelso.Error{Code: problem.RateLimited, Detail: "declared reads: the lookup " + f.op, RetryAfter: f.retry}
	}
	return kelso.New(problem.TargetUnresolved, unresolved+": the lookup "+f.op+" was refused by "+f.layer)
}

func errPreviewFailed(f *readFailure) *kelso.Error {
	if f != nil && f.final != nil {
		return f.final
	}
	return kelso.New(problem.UpstreamError, "the preview could not read the current state")
}

// previewFailed is the error of a Preview or Plan whose declared reads failed (f, the first failure), given the op
// code's own error. When the failure is the service's answer that what the read names doesn't exist
// (readFailure.notFound), the call's error is the op code's: its invalid_input when it refused its input for it
// (kit.UnknownRef: an id a field names that doesn't exist), or not_found when it passed the answer on (the project or
// team the write is for), as a call of the read op would answer. Else it is errPreviewFailed. Nothing is sent either
// way; only the error says whose the problem is.
func previewFailed(f *readFailure, err error) *kelso.Error {
	if f == nil || f.final != nil || !f.notFound {
		return errPreviewFailed(f)
	}
	var ke *kelso.Error
	if errors.As(ErrorFor(err), &ke) && (ke.Code == problem.InvalidInput || ke.Code == problem.NotFound) {
		return ke
	}
	return errPreviewFailed(f)
}

// saysNotFound reports whether err is a read op's own word that the service has no such item: the class of its
// answer (a 404, or a GraphQL error or an empty list in a 200), never a refusal by the gateway or the broker.
func saysNotFound(err error) bool {
	var ke *kelso.Error
	var se *kit.Error
	return !errors.As(err, &ke) && errors.As(err, &se) && se.Class == kit.ErrNotFound
}

// errBrokerUpgrade is the call's error when the connection's broker refused a declared read with route_mismatch
// and announced an older manifest of the connector than the gateway's: it doesn't route a read op the gateway's
// manifest does (version skew, 06 Manifest versions: a 1.2.0 broker doesn't know linear.comment.get,
// notion.discussion.get or telegram.chat.membership.get). The call fails with broker_upgrade_needed naming the read
// op, never with a broken write: a write whose check couldn't be read is not sent.
func errBrokerUpgrade(op, brokerVersion, gatewayVersion string) *kelso.Error {
	return &kelso.Error{Code: problem.BrokerUpgradeNeeded, Refusal: grant.RefusalRouteMismatch,
		Detail: "the connection's broker can't run the declared read " + op + " (its manifest " + brokerVersion +
			" is older than the gateway's " + gatewayVersion + "); upgrade the broker"}
}

// errReadRouteRefused is the detail of a declared read's route_mismatch when the broker's manifest isn't known to
// be older: the read's URL is outside the connection's fence or bound config (a host or config the broker's local
// operator changed), or the broker's version is unknown.
const errReadRouteRefused = "the broker refused the read's route (route_mismatch): an older manifest, or a connection whose host or config changed"

// readRouteRefused maps a declared read's route_mismatch: broker_upgrade_needed only when the broker announced an
// older version of the connector's manifest than the gateway's (m), else broker_refused with errReadRouteRefused.
// Both decide the call.
func readRouteRefused(op string, m *manifest.Manifest, announced map[string]string) *kelso.Error {
	if m != nil {
		if bv, ok := announced[m.ID]; ok {
			b, berr := manifest.ParseSemver(bv)
			g, gerr := manifest.ParseSemver(m.Version)
			if berr == nil && gerr == nil && b.Compare(g) < 0 {
				return errBrokerUpgrade(op, bv, m.Version)
			}
		}
	}
	return &kelso.Error{Code: problem.BrokerRefused, Refusal: grant.RefusalRouteMismatch, Detail: errReadRouteRefused}
}

// Why the runtime refused a declared read before sending it (call.read_refused, refusal.reason).
const (
	reasonOff         = "off"          // no audit log or no authorizer configured
	reasonPolicy      = "policy"       // policy would not allow a call of the read op (or it doesn't describe)
	reasonWritePolicy = "write_policy" // policy denies a write's read (its pre-decision, write_reads.go)
	reasonRawPreview  = "raw_preview"  // a raw kit.Read in a preview: previews read content with kit.ReadOp
	reasonUnbound     = "unbound"      // a raw kit.Read that isn't the read op's own request for the decided input
	reasonLimit       = "limit"        // more than MaxReadsPerRun
	reasonUndeclared  = "undeclared"   // not a declared read op of the calling op
	reasonScope       = "scope"        // the caller lacks ops:read
	reasonConstraint  = "constraints"  // the caller's token constraints exclude the read op
	reasonRate        = "rate"         // the rate limit
	reasonRoute       = "route"        // not one of the read op's routes (or not a read method)
	reasonProvider    = "provider"     // a provider's rule leaves the read op no way for this caller
)

// readFailure is the first failed declared read of a reader: the read op (id@version) and the layer that refused
// it, as errLookupFailed renders them.
type readFailure struct {
	op    string
	layer string
	rate  bool
	retry time.Duration
	// final is the call's error when the read's failure decides it: the broker refused the read with route_mismatch
	// (errBrokerUpgrade), a write's read was denied by its pre-decision (write_reads.go), or the read op's code made
	// a typed refusal of the service's answer (answerRefusal).
	final *kelso.Error
	// answered: the read reached the service and its answer is the failure (a non-2xx status, or notFound); no layer
	// refused it.
	answered bool
	// notFound: the service answered that what the read names doesn't exist or isn't visible: the read's HTTP 404, or
	// the read op's code read it from the answer (saysNotFound).
	notFound bool
	// refusal is the broker's refusal code when the broker refused the read (ceiling_denied, ...).
	refusal string
}

// answerRefusals are the codes with which a read op's code (kit.ReadOp) refuses a file on the service's answer, as a
// call of the read op would: the file is too large for the service to serve (the Telegram Bot API's "file is too
// big" answer to getFile, which telegram.file.get reports as file_too_large), or the item is withheld at its source
// (a mail message an intake connection's check holds, which the broker refuses held and mail.message.get reports as
// withheld_by_filter, as for an item the content filter withholds). The read reached the service and the service
// answered; the call that read it fails with the same refusal, not with target_unresolved or a failed preview. Conflict is a read
// op's word that the item is in a state it can't give (google.draft.raw.get of a draft that Google's tool doesn't show whole).
var answerRefusals = map[problem.Code]bool{problem.FileTooLarge: true, problem.WithheldByFilter: true, problem.Conflict: true}

// answerRefusal records err as the call's final error when it is a typed refusal (answerRefusals) the read op ro
// made of the service's answer: the reader's only failure so far is that answer. It reports whether it did.
func (rd *reader) answerRefusal(ro manifest.Op, err error) bool {
	var ce *kit.CallError
	if !errors.As(err, &ce) || !answerRefusals[ce.Code] {
		return false
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	if rd.why == nil || !rd.why.answered || rd.why.op != manifest.OpRef(ro) || rd.why.final != nil {
		return false
	}
	rd.why.final = &kelso.Error{Code: ce.Code, Detail: ce.Reason, Err: err}
	return true
}

// layers names, for each runtime refusal reason, the layer a caller would change.
var layers = map[string]string{
	reasonScope:       "the token's scopes (ops:read)",
	reasonConstraint:  "the token's constraints",
	reasonPolicy:      "policy",
	reasonWritePolicy: "policy",
	reasonRate:        "the declared-read rate limit",
	reasonOff:         "the gateway (declared reads are off)",
}

// reader sends the declared reads of one Describe, Preview, Plan or Run.
type reader struct {
	rt      *Runtime
	p       core.Principal
	call    core.CallID
	conn    catalog.Connection
	m       *manifest.Manifest
	op      manifest.Op // the calling op
	purpose string
	broker  core.BrokerID // the run's broker; "" picks one per read
	// decided is set by Run of a download op: its declared reads are decided by the download decision.
	decided bool
	// pre is the download op's input while its metadata step runs in Describe: its reads are decided by the
	// download pre-decision (download_reads.go).
	pre json.RawMessage
	// write is the write's canonical targets while rd serves a write's Preview, Plan or Run: its reads are authorized
	// as part of the write (write_reads.go). nil otherwise.
	write map[string][]string
	// ownChecked is set while rd serves a write's Plan: each read the write's decision permits is also decided as
	// the requester's own read (ops:read, token constraints, an outright allow), and notOwn records that one wasn't,
	// so a plan that sends nothing can't run without an approval on the strength of the write's reads
	// (Plan.NothingToSend).
	ownChecked, notOwn bool
	// source is set for an author permission lookup at watch intake (IntakeAuthorPush): the read is the gateway's
	// for that watch source, so no person's scopes, constraints or policy decide it; the broker's ceiling still does.
	source *core.IntakeSource

	mu   sync.Mutex
	n    int
	fail bool
	why  *readFailure // the first failure
	// api and tool say by which ways reads may have reached the service.
	api, tool bool
}

// newReader returns the reader of one runtime entry point. The call id is the pipeline's (core.WithCall; Run passes
// its RunRequest's); a Describe without one (policy explain) gets a fresh id, so its reads are still audited and
// reconciled.
func (r *Runtime) newReader(ctx context.Context, p core.Principal, conn catalog.Connection, e catalog.Entry, purpose string, brk core.BrokerID) *reader {
	call, ok := core.CallOf(ctx)
	if !ok {
		call = core.CallID(ids.New(ids.PrefixCall))
	}
	return &reader{rt: r, p: p, call: call, conn: conn, m: e.Manifest, op: e.Op, purpose: purpose, broker: brk}
}

// Read implements kit.Reader for every Ctx of the runtime (describeCtx is embedded by planCtx and runCtx).
func (c *describeCtx) Read(readOp string, req *kit.Request) (*kit.Response, error) {
	if c.rd == nil {
		return nil, kit.ErrNoReader
	}
	return c.rd.read(c.Context, readOp, req)
}

var _ kit.Reader = (*describeCtx)(nil)

// ReadsLeft implements kit.ReadBudget for every Ctx of the runtime: the declared reads left of MaxReadsPerRun.
func (c *describeCtx) ReadsLeft() int {
	if c.rd == nil {
		return 0
	}
	return MaxReadsPerRun - c.rd.count()
}

var _ kit.ReadBudget = (*describeCtx)(nil)

// failed reports whether a declared read failed: refused, not sent, without an answer or answered non-2xx.
func (rd *reader) failed() bool {
	if rd == nil {
		return false
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	return rd.fail
}

// took reports by which ways reads may have reached the service.
func (rd *reader) took() (api, tool bool) {
	if rd == nil {
		return false, false
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	return rd.api, rd.tool
}

// count reports how many declared reads were asked for.
func (rd *reader) count() int {
	if rd == nil {
		return 0
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	return rd.n
}

func (rd *reader) markFailed() {
	rd.mu.Lock()
	rd.fail = true
	rd.mu.Unlock()
}

// failedWith marks the reader failed and keeps the first failure's read op and layer. A refusal with the code
// rate_limited (the gateway's read rate limit or the broker's) is kept as a rate refusal with its retry delay.
func (rd *reader) failedWith(ro *manifest.Op, layer string, err error) {
	f := &readFailure{op: "a declared read", layer: layer}
	if ro != nil {
		f.op = manifest.OpRef(*ro)
	}
	var ke *kelso.Error
	if errors.As(err, &ke) && (ke.Code == problem.BrokerUpgradeNeeded || ke.Code == problem.WithheldByFilter || ke.Code == problem.ProviderRule ||
		ke.Code == problem.PolicyDenied && (ke.Detail == errWriteReadDenied || ke.Rule == core.RuleMay) ||
		ke.Code == problem.BrokerRefused && ke.Detail == errReadRouteRefused) {
		f.final = ke
	}
	if errors.As(err, &ke) && ke.Code == problem.RateLimited {
		f.rate, f.retry = true, ke.RetryAfter
	}
	if errors.As(err, &ke) {
		f.refusal = ke.Refusal
	}
	rd.record(f)
}

// notSigned records a read that got no grant. What the live check refuses is refused for the whole call, so it is the
// call's error whatever op code makes of the read.
func (rd *reader) notSigned(ro manifest.Op, err error) error {
	ke := notSigned(err)
	f := &readFailure{op: manifest.OpRef(ro), layer: brokerLayer(ke)}
	if ke.Code != problem.Internal {
		f.layer, f.final = "the live check", ke
	}
	rd.record(f)
	return ke
}

// record marks the reader failed and keeps f when it is the first failure.
func (rd *reader) record(f *readFailure) {
	rd.mu.Lock()
	defer rd.mu.Unlock()
	rd.fail = true
	if rd.why == nil {
		rd.why = f
	}
}

// recordNotFound notes that the read op ro found no such item in the service's answer, when that is the reader's first
// failure: nothing failed before it, or only the answer itself did.
func (rd *reader) recordNotFound(ro manifest.Op) {
	rd.mu.Lock()
	defer rd.mu.Unlock()
	op := manifest.OpRef(ro)
	switch {
	case rd.why == nil && !rd.fail:
		rd.fail, rd.why = true, &readFailure{op: op, layer: "the service (not found)", answered: true, notFound: true}
	case rd.why != nil && rd.why.answered && rd.why.op == op:
		rd.why.notFound = true
	}
}

// failure returns the first failure, nil when none was recorded.
func (rd *reader) failure() *readFailure {
	if rd == nil {
		return nil
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	return rd.why
}

func (rd *reader) read(ctx context.Context, readOp string, req *kit.Request) (*kit.Response, error) {
	ro, err := rd.declared(ctx, readOp)
	if err != nil {
		return nil, err
	}
	if rd.purpose == PurposePreview {
		return nil, rd.refuse(ctx, &ro, reasonRawPreview, kelso.New(problem.Internal, "a preview reads content with kit.ReadOp"))
	}
	if req == nil {
		return nil, rd.refuse(ctx, &ro, reasonRoute, kelso.New(problem.Internal, "declared read"))
	}
	p, _, err := prepare(rd.m, ro, rd.conn.Config, req)
	if err != nil || !readMethod(p) {
		return nil, rd.refuse(ctx, &ro, reasonRoute, kelso.New(problem.Internal, "declared read outside the read op's routes"))
	}
	if rd.count() >= MaxReadsPerRun {
		// Before the policy decision: a loop of reads costs no Describe or decision once over the cap.
		return nil, rd.refuse(ctx, &ro, reasonLimit, kelso.New(problem.LimitExceeded, "declared reads per op run"))
	}
	impl, err := rd.impl(ctx, ro)
	if err != nil {
		return nil, err
	}
	input, err := pathInput(impl.Definition().InputSchema, req.PathParams)
	if err != nil {
		return nil, rd.refuse(ctx, &ro, reasonPolicy, kelso.New(problem.InvalidInput, "declared read input"))
	}
	// Policy decides the read on input; what is sent must be what a call of the read op on input sends, so a query,
	// a body or a header the input doesn't name can't widen the request past the decision.
	if !rd.bound(ctx, impl, ro, input, p) {
		return nil, rd.refuse(ctx, &ro, reasonUnbound, kelso.New(problem.Internal, "declared read is not the read op's request for its input"))
	}
	ctx, err = rd.authorize(ctx, ro, input)
	if err != nil {
		return nil, err
	}
	return rd.readAs(ctx, ro, req)
}

// bound reports whether p is the first request the read op's own code builds for input (prepared the same way):
// same method, route, path, query, headers and body. The read op runs on a Ctx that sends nothing.
func (rd *reader) bound(ctx context.Context, impl kit.AnyOp, ro manifest.Op, input json.RawMessage, p *kit.Prepared) bool {
	cc := &captureCtx{Context: ctx, conn: kitConnection(rd.conn), now: rd.rt.cfg.Clock.Now()}
	_, _ = invokeRead(impl, cc, input)
	if cc.req == nil {
		return false
	}
	want, _, err := prepare(rd.m, ro, rd.conn.Config, cc.req)
	if err != nil {
		return false
	}
	return want.Method == p.Method && want.Slot == p.Slot && want.Route.Path == p.Route.Path && want.Path == p.Path &&
		want.RawQuery == p.RawQuery && bytes.Equal(want.Body, p.Body) &&
		maps.EqualFunc(want.Header, p.Header, func(a, b []string) bool { return slices.Equal(a, b) })
}

// errCaptured stops a read op's code at its first request (captureCtx).
var errCaptured = errors.New("opruntime: request captured")

// captureCtx is the Ctx bound runs a read op on: it records the first request and sends nothing.
type captureCtx struct {
	context.Context
	conn kit.Connection
	now  time.Time
	req  *kit.Request
}

func (c *captureCtx) Request(method, pathTemplate string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, pathTemplate, opts...)
}
func (c *captureCtx) Do(req *kit.Request, _ any) error { _, err := c.DoRaw(req); return err }
func (c *captureCtx) DoRaw(req *kit.Request) (*kit.Response, error) {
	if c.req == nil {
		c.req = req
	}
	return nil, errCaptured
}
func (c *captureCtx) Connection() kit.Connection { return c.conn }
func (c *captureCtx) Now() time.Time             { return c.now }

// impl returns the Go op of the declared read op ro.
func (rd *reader) impl(ctx context.Context, ro manifest.Op) (kit.AnyOp, error) {
	e, ok := rd.rt.cfg.Registry.Op(rd.conn.Ref.Connector, rd.conn.Major, ro.ID, ro.Version)
	if !ok || e.Impl == nil {
		return nil, rd.refuse(ctx, &ro, reasonUndeclared, kelso.New(problem.Internal, "declared read op has no Go op"))
	}
	return e.Impl, nil
}

// authorize asks Config.Authorize whether a call of ro on input by the caller would be allowed; anything else
// refuses the read (call.read_refused with the authorizer's code and rule). Op code gets a fixed policy_denied.
// A write's read authorized as part of the write returns ctx marked for its audit entries (write_reads.go).
func (rd *reader) authorize(ctx context.Context, ro manifest.Op, input json.RawMessage) (context.Context, error) {
	if rd.source != nil || // a trust lookup at intake: the watch source's standing authority (IntakeAuthorPush)
		rd.decided { // a download op's reads at Run: covered by the Run's decision (download_reads.go)
		return ctx, nil
	}
	p, err := rd.callerNow(ctx)
	if err != nil {
		return ctx, rd.notSigned(ro, err)
	}
	switch {
	case rd.pre != nil: // a download op's metadata step in Describe: the download pre-decision
		err := rd.rt.cfg.DownloadReads.AuthorizeDownloadRead(ctx, p, rd.conn.Ref.ID, rd.op.ID, rd.op.Version, rd.pre)
		if err == nil {
			return ctx, nil
		}
		ke := asError(err)
		return ctx, rd.refuseWith(ctx, &ro, reasonPolicy, ke.Code, ke.Rule, kelso.New(problem.PolicyDenied, "declared read"))
	case rd.write != nil: // a write's read: the read op's pre-decision (write_reads.go)
		bound, err := rd.rt.cfg.WriteReads.AuthorizeWriteRead(ctx, p, rd.conn.Ref.ID, ro.ID, ro.Version, input, rd.write)
		if err != nil {
			ke := asError(err)
			return ctx, rd.refuseWith(ctx, &ro, reasonWritePolicy, ke.Code, ke.Rule,
				kelso.New(problem.PolicyDenied, errWriteReadDenied))
		}
		if bound {
			if rd.ownChecked && !rd.ownAllowed(ctx, p, ro, input) {
				rd.mu.Lock()
				rd.notOwn = true
				rd.mu.Unlock()
			}
			return authorizedByWrite(ctx), nil
		}
		if err := rd.ownRead(ctx, p, ro); err != nil { // not bound to the write's target: the caller's own read
			return ctx, err
		}
	}
	if con := rd.conn.Ref.ID; rd.purpose == PurposeLookup && rd.op.Kind == manifest.KindWrite && p.Constraints.LeavesOut(con, rd.op.Categories()) == "" {
		// A login that may make this write and not read here still has to say what it writes to. It learns whether that exists,
		// and nothing else the lookup answers.
		p.Constraints = p.Constraints.WithRead(con)
	}
	err = rd.rt.cfg.Authorize.AuthorizeRead(ctx, p, rd.conn.Ref.ID, ro.ID, ro.Version, input)
	if err == nil {
		return ctx, nil
	}
	ke := asError(err)
	if rd.write != nil && ke.Rule == core.RuleMay { // the caller's own limit, so it may be told what would help
		return ctx, rd.refuseWith(ctx, &ro, reasonPolicy, ke.Code, ke.Rule, &kelso.Error{Code: problem.PolicyDenied, Rule: core.RuleMay,
			Layer: ke.Layer, Detail: core.RuleMay + ": this change also reads something else on the connection (" + ro.ID +
				"), and this login has no right to read there"})
	}
	return ctx, rd.refuseWith(ctx, &ro, reasonPolicy, ke.Code, ke.Rule, kelso.New(problem.PolicyDenied, "declared read"))
}

// errWriteReadDenied is the detail of the call's policy_denied when policy denies a write's declared read: the write
// is refused with it (write_reads.go).
const errWriteReadDenied = "policy denies a read this write makes first"

func asError(err error) *kelso.Error {
	var ke *kelso.Error
	if errors.As(err, &ke) && ke.Code != "" {
		return ke
	}
	return kelso.New(problem.Internal, "")
}

// pathInput is the input of a call of a read op made of a raw declared read's path parameters: each placeholder by
// name, a JSON number when the read op's input schema types that property integer or number (and the value is
// one), a string otherwise. The read op's Describe validates it, so an input the op doesn't take refuses the read.
func pathInput(schema json.RawMessage, params map[string]string) (json.RawMessage, error) {
	var s struct {
		Properties map[string]struct {
			Type json.RawMessage `json:"type"`
		} `json:"properties"`
	}
	_ = json.Unmarshal(schema, &s) // no schema: every value a string, and Describe decides
	in := make(map[string]any, len(params))
	for k, v := range params {
		if k == "" {
			return nil, errors.New("invalid request")
		}
		in[k] = v
		if numeric(s.Properties[k].Type) {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && strconv.FormatInt(n, 10) == v {
				in[k] = n
			}
		}
	}
	return json.Marshal(in)
}

// numeric reports whether a JSON Schema type (a name or a list of names) includes integer or number.
func numeric(t json.RawMessage) bool {
	var one string
	if json.Unmarshal(t, &one) == nil {
		return one == "integer" || one == "number"
	}
	var many []string
	if json.Unmarshal(t, &many) == nil {
		return slices.Contains(many, "integer") || slices.Contains(many, "number")
	}
	return false
}

// declared resolves a declared read op for the caller: declared reads are on (an audit log and an authorizer),
// readOp is a read op the calling op declares (manifest.DeclaredRead), the caller holds ops:read and its token
// constraints allow it.
func (rd *reader) declared(ctx context.Context, readOp string) (manifest.Op, error) {
	if rd.rt.cfg.Audit == nil || rd.rt.cfg.Authorize == nil {
		rd.failedWith(nil, layers[reasonOff], kit.ErrNoReader)
		return manifest.Op{}, kit.ErrNoReader
	}
	ro, err := rd.m.DeclaredRead(rd.op, readOp)
	if rd.purpose == PurposeTrust {
		ro, err = rd.trustRead(readOp)
	}
	if err != nil {
		// A connector bug, or connector code reaching for a route it didn't declare: never sent.
		return manifest.Op{}, rd.refuse(ctx, nil, reasonUndeclared, kelso.New(problem.Internal, "undeclared read"))
	}
	if rd.write != nil {
		return ro, nil // a write's read: authorize checks the scope and constraints when the write doesn't cover it
	}
	if rd.source != nil {
		return ro, nil // the gateway's read for a watch source (IntakeAuthorPush): no person's token applies
	}
	return ro, rd.ownRead(ctx, rd.p, ro)
}

// callerNow is who makes the read, as they stand now: while a call runs, what they lost since it began counts for its reads as
// it does for its orders. Before a call runs, they are who it came from.
func (rd *reader) callerNow(ctx context.Context) (core.Principal, error) {
	j := core.JudgeFrom(ctx)
	if j == nil {
		return rd.p, nil
	}
	asking, done := context.WithTimeout(ctx, useWait)
	defer done()
	p, err := j.Caller(asking)
	if err != nil {
		if asking.Err() != nil {
			err = kelso.Wrap(problem.Transient, err, "kelso couldn't check in time who makes a read of the call, so it wasn't sent")
		}
		stopped(ctx, notSigned(err))
		return core.Principal{}, err
	}
	// The call stays in the session that it began in, also after a renewal, and never gets a scope that its token didn't have:
	// that can have fewer than its access.
	p.Session, p.Chain = rd.p.Session, rd.p.Chain
	p.Scopes = slices.DeleteFunc(slices.Clone(p.Scopes), func(s string) bool { return !rd.p.HasScope(s) })
	return p, nil
}

// ownRead checks what a declared read needs as p's own read of ro: ops:read and token constraints that allow the read op.
// ownAllowed reports, without refusing or auditing anything, whether the requester could make the read ro with input
// as a read of its own: ops:read, the token's op constraints, and an outright allow (ask is not one).
func (rd *reader) ownAllowed(ctx context.Context, p core.Principal, ro manifest.Op, input json.RawMessage) bool {
	return p.HasScope(core.ScopeOpsRead) && tokens.OpAllowed(p.Constraints, ro.ID, ro.Version) &&
		rd.rt.cfg.Authorize != nil && rd.rt.cfg.Authorize.AuthorizeRead(ctx, p, rd.conn.Ref.ID, ro.ID, ro.Version, input) == nil
}

func (rd *reader) ownRead(ctx context.Context, p core.Principal, ro manifest.Op) error {
	if !p.HasScope(core.ScopeOpsRead) {
		return rd.refuse(ctx, &ro, reasonScope, core.MissingScope(p, core.ScopeOpsRead))
	}
	if !tokens.OpAllowed(p.Constraints, ro.ID, ro.Version) {
		return rd.refuse(ctx, &ro, reasonConstraint, kelso.New(problem.NotFound, "op"))
	}
	return nil
}

// readAs sends one request as a read of the declared read op ro: within MaxReadsPerRun and the rate limit, and only
// if it is one of ro's routes with a read method.
func (rd *reader) readAs(ctx context.Context, ro manifest.Op, req *kit.Request) (*kit.Response, error) {
	if err := rd.admit(ctx, ro); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, rd.refuse(ctx, &ro, reasonRoute, kelso.New(problem.Internal, "declared read"))
	}
	p, target, err := prepare(rd.m, ro, rd.conn.Config, req)
	if err != nil || !readMethod(p) {
		// Not one of the read op's routes: refused before anything is signed.
		return nil, rd.refuse(ctx, &ro, reasonRoute, kelso.New(problem.Internal, "declared read outside the read op's routes"))
	}
	return rd.send(ctx, ro, p, target)
}

// admit counts a request as one of the reads of ro: within MaxReadsPerRun and the rate limit.
func (rd *reader) admit(ctx context.Context, ro manifest.Op) error {
	rd.mu.Lock()
	rd.n++
	n := rd.n
	rd.mu.Unlock()
	if n > MaxReadsPerRun {
		return rd.refuse(ctx, &ro, reasonLimit, kelso.New(problem.LimitExceeded, "declared reads per op run"))
	}
	key := string(rd.p.Workspace) + "\x00" + string(rd.conn.Ref.ID) + "\x00" + string(rd.p.Root())
	if rd.source != nil {
		// The gateway's lookups for a watch source have their own bucket: a busy watch doesn't spend its root's own
		// calls' reads.
		key += "\x00intake"
	}
	if ok, wait, logIt := rd.rt.limits.allow(key, rd.rt.cfg.Clock.Now()); !ok {
		err := &kelso.Error{Code: problem.RateLimited, Detail: "declared reads", RetryAfter: wait}
		if !logIt {
			// At most one rate refusal per bucket and second is audited: a flood is one entry a second.
			rd.failedWith(&ro, layers[reasonRate], err)
			return err
		}
		return rd.refuse(ctx, &ro, reasonRate, err)
	}
	return nil
}

// ReadOp implements kit.OpReader for every Ctx of the runtime.
func (c *describeCtx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	if c.rd == nil {
		return nil, kit.ErrNoReader
	}
	return c.rd.readOp(c.Context, c.now, readOp, input)
}

var _ kit.OpReader = (*describeCtx)(nil)

// readOp runs the declared read op itself (its Go code from the registry) on input with a Ctx whose requests are
// declared reads of that op, and returns its projected output. For a preview the output is screened as the read op's
// output (Config.Screen) before op code sees it; without a screener a preview's op read fails closed.
func (rd *reader) readOp(ctx context.Context, now time.Time, readOp string, input json.RawMessage) (json.RawMessage, error) {
	ro, err := rd.declared(ctx, readOp)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (json.RawMessage, error) { rd.markFailed(); return nil, err }
	impl, err := rd.impl(ctx, ro)
	if err != nil {
		return nil, err
	}
	if rd.purpose == PurposePreview && rd.rt.cfg.Screen == nil {
		return fail(kit.ErrNoReader)
	}
	ctx, err = rd.authorize(ctx, ro, input)
	if err != nil {
		return nil, err
	}
	byTool, err := rd.rt.way(ctx, rd.m, ro, rd.conn, rd.p, now)
	if err != nil {
		return nil, rd.refuse(ctx, &ro, reasonProvider, asError(err))
	}
	oc := &opReadCtx{Context: ctx, conn: kitConnection(rd.conn), now: now, byTool: byTool, rd: rd, ro: ro}
	out, err := invokeRead(impl, oc, input)
	if err != nil && oc.failed != nil {
		rd.record(oc.failed)
	}
	if _, ok := kit.IsNotInTarget(err); ok {
		// 25 Binding: the read answered and its code found the file outside the target. That is the call's
		// file_not_in_target, not a failed read; a refused or failed request inside it has marked the read failed
		// already, and target_unresolved still wins then.
		return nil, err
	}
	if rd.answerRefusal(ro, err) {
		return nil, err // the read failed; its failure is the read op's typed refusal (answerRefusal)
	}
	if err != nil {
		if saysNotFound(err) {
			rd.recordNotFound(ro)
		}
		return fail(err)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return fail(kelso.Wrap(problem.Internal, err, "declared read output"))
	}
	if err := rd.fileItems(ctx, ro, b); err != nil { // download_reads.go
		// Kept as the read's final failure: a Describe, Preview or Plan refused here answers withheld_by_filter, as
		// Run does, not a failed lookup or preview.
		rd.failedWith(&ro, "the content filter", err)
		return nil, err
	}
	if rd.purpose == PurposePreview {
		if b, err = rd.rt.cfg.Screen.ScreenRead(ctx, rd.screenPrincipal(ctx), rd.conn.Ref.ID, ro.ID, ro.Version, b); err != nil {
			return fail(errPreviewFailed(nil))
		}
	}
	return b, nil
}

// invokeRead runs a read op's code; a panic fails the read, never the process (its value is not kept).
func invokeRead(op kit.AnyOp, ctx kit.Ctx, input json.RawMessage) (out any, err error) {
	defer func() {
		if v := recover(); v != nil {
			out, err = nil, kelso.New(problem.Internal, "declared read op panicked")
		}
	}()
	return op.Invoke(ctx, input)
}

// opReadCtx is the Ctx of a read op run by ReadOp: its requests are declared reads of that op, through the caller's
// reader (same limits, audit and purpose). It sends no declared reads of its own, and gives one page of a list.
type opReadCtx struct {
	context.Context
	conn kit.Connection
	now  time.Time
	// byTool: the read goes by ro's tool, not the API (way)
	byTool bool
	rd     *reader
	ro     manifest.Op
	// failed is the first error a tool answered with. It fails the read only if ro's code ends in an error too: a tool that refuses
	// one form of an item may give another.
	failed *readFailure
}

var (
	_ kit.Ctx     = (*opReadCtx)(nil)
	_ kit.OnePage = (*opReadCtx)(nil)
)

// OnePage implements kit.OnePage.
func (c *opReadCtx) OnePage() {}

func (c *opReadCtx) Request(method, pathTemplate string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, pathTemplate, opts...)
}

func (c *opReadCtx) Do(req *kit.Request, out any) error {
	resp, err := c.DoRaw(req)
	if err != nil {
		return err
	}
	return kit.DecodeResponse(resp, out, c.now)
}

func (c *opReadCtx) DoRaw(req *kit.Request) (*kit.Response, error) {
	return c.rd.readAs(c.Context, c.ro, req)
}
func (c *opReadCtx) Connection() kit.Connection { return c.conn }
func (c *opReadCtx) Now() time.Time             { return c.now }

// readMethod re-checks what the broker checks at step 8: a declared read sends a GET, a HEAD or a read_post POST.
func readMethod(p *kit.Prepared) bool {
	return p.Method == http.MethodGet || p.Method == http.MethodHead || (p.Method == http.MethodPost && p.Route.ReadPost)
}

// send signs a read grant for the prepared request, executes it at the broker, audits it and returns the answer.
func (rd *reader) send(ctx context.Context, ro manifest.Op, p *kit.Prepared, target string) (*kit.Response, error) {
	rh, err := grant.RequestHash(p.Method, target, p.Header, p.Body)
	if err != nil {
		err = kelso.Wrap(problem.Internal, err, "request hash")
		rd.failedWith(&ro, brokerLayer(err), err)
		return nil, err
	}
	var resp *kit.Response
	err = rd.exec(ctx, ro, readAction{
		act: grant.Action{K: grant.ActionHTTP, Op: manifest.OpRef(ro), Slot: p.Slot, RH: rh}, hash: rh, body: p.Body,
		ex: &brokerv1.ExecRequest{Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
			Method: p.Method, Url: target, Headers: protoHeaders(p.Header), BodySize: uint64(len(p.Body)),
			CredentialSlot: p.Slot,
		}}},
		answer: func(res core.ExecResult, out *readOutcome) error {
			h := res.Result.GetHttp()
			if h == nil {
				return kelso.New(problem.UnknownOutcome, "no http response")
			}
			out.http = int(h.GetStatus())
			header := http.Header{}
			for _, kv := range h.GetHeaders() {
				header.Add(kv.GetName(), kv.GetValue())
			}
			resp = &kit.Response{Status: int(h.GetStatus()), Header: header, Body: res.Body}
			return nil
		},
		refused: func(res core.ExecResult) error {
			if res.Result.GetRefusal() == grant.RefusalRouteMismatch {
				return readRouteRefused(manifest.OpRef(ro), rd.m, res.Manifests)
			}
			return rd.rt.hostsApp(ctx, rd.p.Workspace, rd.conn.Ref.ID, refusalOf(res.Result))
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Status < 200 || resp.Status > 299 {
		rd.record(&readFailure{op: manifest.OpRef(ro), layer: fmt.Sprintf("the service (HTTP %d)", resp.Status), answered: true,
			notFound: resp.Status == http.StatusNotFound})
	}
	return resp, nil
}

// readAction is one request of a declared read: the grant's action and its hash, what the broker is sent, and how its result
// is read.
type readAction struct {
	act     grant.Action
	hash    []byte
	ex      *brokerv1.ExecRequest // with its action only
	body    []byte
	answer  func(res core.ExecResult, out *readOutcome) error // of a result that is OK
	refused func(res core.ExecResult) error
	// unsent, when set, is told that the router refused the request, so that no broker got it.
	unsent func()
	// sent, when set, is told how many times a tool's request may have reached the service, the last time after at.
	sent    func(at time.Time, times int64)
	auditID string
	before  func(readOutcome) error
}

// exec signs a read grant for a, executes it at the broker and audits it.
func (rd *reader) exec(ctx context.Context, ro manifest.Op, a readAction) error {
	if journal := core.CallJournalFrom(ctx); journal != nil {
		return rd.journalExec(ctx, ro, a, journal)
	}
	return rd.execRead(ctx, ro, a)
}

func (rd *reader) execRead(ctx context.Context, ro manifest.Op, a readAction) error {
	cfg := rd.rt.cfg
	wsp := rd.p.Workspace
	fail := func(err error) error { rd.failedWith(&ro, brokerLayer(err), err); return err }
	var err error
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
	if reply := a.ex.GetMcp().GetReply(); len(reply) > 0 {
		if err := rd.rt.useServiceGrant(ctx, rd.p.Workspace, reply); err != nil {
			return fail(err)
		}
		sum, err := grant.JSONHash(reply)
		if err != nil {
			return fail(core.ErrJournalChanged)
		}
		a.act.Reply = sum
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
		Act:   a.act,
		Cls:   grant.Class{Kind: manifest.KindRead, Eff: []grant.Effect{}, Crit: false},
		Chain: chain,
		Dec:   grant.Decision{Out: string(core.OutcomeAllow), PV: make([]byte, 32), Rules: []string{"kelso.read." + rd.purpose}},
	}
	if err := rd.rt.name(&g.Act, rd.m, rd.p, wsp, brk); err != nil {
		return fail(err)
	}
	signed, err := grant.Sign(ctx, signer, g)
	if err != nil {
		return rd.notSigned(ro, err)
	}
	a.ex.ExecId, a.ex.Grant = string(rd.call)+".r"+hex.EncodeToString(gid[:6]), signed
	a.ex.DeadlineUnixMs = now.Add(cfg.Timeout).UnixMilli()
	if a.before != nil {
		if err := a.before(readOutcome{broker: brk, gid: gid, consumer: g.Act.Consumer, status: "unknown"}); err != nil {
			return fail(err)
		}
	}
	xctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	req := core.ExecRequest{Workspace: wsp, Broker: brk, Exec: a.ex, Body: a.body,
		Slots: serverSlots(rd.m, a.ex.GetMcp().GetServer(), rd.conn.Config), ConnectionSlots: manifest.Slots(*rd.m)}
	res, err := cfg.Router.Execute(xctx, req)
	cancel()
	out := readOutcome{broker: brk, gid: gid, consumer: g.Act.Consumer, slots: answerSlots(req, res.Result)}
	sent := int64(1)
	switch {
	case err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)):
		out.status, err = "unknown", kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
	case err != nil:
		// The router refused before sending (no broker, in-flight limit): no grant reached a broker.
		out.gid, sent = nil, 0
		if a.unsent != nil {
			a.unsent()
		}
	case res.Result == nil:
		out.status, err = "unknown", kelso.New(problem.UnknownOutcome, "no result")
	default:
		r := res.Result
		sent = timesSent(r)
		if len(r.GetReceipt()) > 0 {
			sum := sha256.Sum256(r.GetReceipt())
			out.receipt = sum[:]
			out.openings = audit.Openings(r)
			rd.rt.verifyReceipt(ctx, wsp, brk, rd.call, r, gid, a.hash)
		}
		out.refusal = r.GetRefusal()
		switch r.GetStatus() {
		case brokerv1.ExecResult_OK:
			out.status = "ok"
			err = a.answer(res, &out)
		case brokerv1.ExecResult_REFUSED:
			out.status, err = "failed", a.refused(res)
		case brokerv1.ExecResult_FAILED:
			out.status, err = "failed", requestFailed(r)
		default:
			out.status, err = "unknown", &kelso.Error{Code: problem.UnknownOutcome, Detail: "broker", Refusal: r.GetRefusal()}
			if a.ex.GetMcp() != nil {
				err = unknownMCP(r)
			}
		}
	}
	if sent > 0 {
		rd.mu.Lock()
		if wayOf(a.act.K) == manifest.WayTool {
			rd.tool = true
		} else {
			rd.api = true
		}
		rd.mu.Unlock()
	}
	if a.sent != nil {
		a.sent(now, sent)
	}
	if aerr := rd.auditWithID(ctx, ro, out, err, a.auditID); aerr != nil {
		// The read can't be accounted for: its answer is not used.
		return fail(&kelso.Error{Code: problem.Internal, Call: string(rd.call), Err: aerr})
	}
	if err != nil {
		return fail(err)
	}
	return nil
}

// brokerLayer names the layer of a read that failed on its way to or at the broker: its refusal code (a ceiling,
// a missing credential; the codes a call's own broker_refused carries) or the gateway's error code (no broker
// reachable, a lost answer). Neither carries content.
func brokerLayer(err error) string {
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		return "the broker"
	}
	if ke.Refusal != "" {
		return "the broker (" + ke.Refusal + ")"
	}
	return "the broker (" + string(ke.Code) + ")"
}

// readOutcome is what the audit entry of a sent read records.
type readOutcome struct {
	broker   core.BrokerID
	gid      []byte // nil when nothing reached a broker
	receipt  []byte
	openings []tlog.Opening
	consumer string
	status   string // ok, failed, unknown
	http     int
	refusal  string   // the broker's code
	slots    []string // the credential slots that the answer may have come by, none without one
}

// refuse audits a declared read the runtime refused before sending and returns err.
func (rd *reader) refuse(ctx context.Context, ro *manifest.Op, reason string, err *kelso.Error) error {
	return rd.refuseWith(ctx, ro, reason, err.Code, "", err)
}

// refuseWith is refuse with the audited code (and rule) differing from the error op code gets.
func (rd *reader) refuseWith(ctx context.Context, ro *manifest.Op, reason string, code problem.Code, rule string, err *kelso.Error) error {
	layer, ok := layers[reason]
	if !ok {
		layer = "the gateway (" + reason + ")"
	}
	rd.failedWith(ro, layer, err)
	e := rd.entry(ctx, core.AuditRefusal, EventReadRefused, ro)
	f := map[string]any{"code": string(code), "step": "read", "reason": reason}
	if rule != "" {
		f["rule"] = rule
	}
	e.Fields["refusal"] = f
	if aerr := audit.Refused(ctx, e.Workspace, e.Kind, func(ctx context.Context) error { return rd.rt.cfg.Audit(ctx, e) }); aerr != nil {
		return &kelso.Error{Code: problem.Internal, Call: string(rd.call), Err: aerr}
	}
	return err
}

// audit appends the entry of a read that was handed to the router: a call entry when a grant reached a broker
// (with its grant, receipt and outcome, as reconciliation reads them), a refusal entry otherwise. The entry is written
// also when the caller has gone, or the receipt would have none, which reconcile reads as an execution the gateway hid.
func (rd *reader) audit(ctx context.Context, ro manifest.Op, out readOutcome, err error) error {
	return rd.auditWithID(ctx, ro, out, err, "")
}

func (rd *reader) auditWithID(ctx context.Context, ro manifest.Op, out readOutcome, err error, id string) error {
	e := rd.readEntry(ctx, ro, out, err)
	e.ID = id
	record := audit.Step
	if out.gid == nil {
		record = audit.Refused
	}
	return record(ctx, e.Workspace, e.Kind, func(ctx context.Context) error { return rd.rt.cfg.Audit(ctx, e) })
}

func (rd *reader) readEntry(ctx context.Context, ro manifest.Op, out readOutcome, err error) core.AuditEntry {
	kind, event := core.AuditCall, EventRead
	if out.gid == nil {
		kind, event = core.AuditRefusal, EventReadRefused
	}
	e := rd.entry(ctx, kind, event, &ro)
	f := e.Fields
	if out.gid != nil {
		f["broker"] = string(out.broker)
		f["grant"] = hex.EncodeToString(out.gid)
		if out.receipt != nil {
			f["receipt"] = hex.EncodeToString(out.receipt)
		}
		f["result"] = map[string]any{"status": out.status, "http": out.http}
		audit.AddExecution(f, out.consumer, out.openings)
		if len(out.slots) > 0 {
			audit.AddSlots(f, core.CameBy("", "", out.slots...).Slots)
		}
	}
	if err != nil {
		r := map[string]any{"code": string(kelso.CodeOf(err)), "step": "read"}
		if out.refusal != "" {
			r["broker"] = out.refusal
		}
		f["refusal"] = r
	}
	return e
}

// entry is the common part of a declared read's audit entry (12 Entry shape): the call, the chain, the connection,
// the read op that ran and, under "read", the op it ran for and why.
func (rd *reader) entry(ctx context.Context, kind core.AuditKind, event string, ro *manifest.Op) core.AuditEntry {
	f := map[string]any{"call": string(rd.call), "chain": chainField(rd.p.Chain), "connection": string(rd.conn.Ref.ID),
		"connector": rd.conn.Ref.Connector, "tier": string(core.TierOp),
		"read": map[string]any{"for": manifest.OpRef(rd.op), "purpose": rd.purpose}}
	by := rd.authorizedBy()
	if isAuthorizedByWrite(ctx) {
		by = AuthorizedByWrite
		if core.IsRenewal(ctx) || core.IsEnding(ctx) {
			by = AuthorizedByUpkeep
		}
	}
	if by != "" {
		f["read"].(map[string]any)["authorized_by"] = by
	}
	if ro != nil {
		f["op"] = manifest.OpRef(*ro)
		if byTool, _ := rd.rt.way(ctx, rd.m, *ro, rd.conn, rd.p, rd.rt.cfg.Clock.Now()); byTool {
			audit.AddSlots(f, rd.m.ToolSlots(*ro, rd.conn.Config))
		}
	}
	if rd.source != nil {
		f["actor"] = "system"
		f["source"] = string(rd.source.ID)
	}
	audit.AddAccess(f, rd.p.Access)
	if rd.p.Session != "" {
		f["session"] = string(rd.p.Session)
	}
	if rd.p.ClientID != "" {
		f["client_id"] = rd.p.ClientID
	}
	return core.AuditEntry{Workspace: rd.p.Workspace, Kind: kind, Event: event, Time: rd.rt.cfg.Clock.Now(), Fields: f}
}

// chainField renders a chain for an audit entry, as the pipeline does.
func chainField(c core.Chain) map[string]any {
	out := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		out[i] = string(id)
	}
	m := map[string]any{"root": string(c.Root()), "leaf": string(c.Leaf()), "ids": out}
	if len(out) > 0 {
		if h, err := grant.ChainHash(out...); err == nil {
			m["hash"] = hex.EncodeToString(h)
		}
	}
	return m
}

// grantChain is the grant's chain of a principal.
func grantChain(c core.Chain) (grant.Chain, error) {
	if len(c.IDs) == 0 {
		return grant.Chain{}, kelso.New(problem.Internal, "empty chain")
	}
	out := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		out[i] = string(id)
	}
	h, err := grant.ChainHash(out...)
	if err != nil {
		return grant.Chain{}, kelso.Wrap(problem.Internal, err, "chain")
	}
	return grant.Chain{Root: out[0], Leaf: out[len(out)-1], H: h}, nil
}

// limiter is a token bucket per key (workspace and connection).
type limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*bucket
}

type bucket struct {
	tokens  float64
	last    time.Time
	refused time.Time // the last rate refusal that was audited
}

// maxBuckets bounds the limiter's memory; full buckets are dropped first.
const maxBuckets = 4096

func newLimiter(r ReadRate) *limiter {
	if r.PerSecond <= 0 {
		r.PerSecond = DefaultReadRate
	}
	if r.Burst <= 0 {
		r.Burst = DefaultReadBurst
	}
	return &limiter{rate: r.PerSecond, burst: float64(r.Burst), buckets: map[string]*bucket{}}
}

// allow takes a token for key at now; when there is none it returns how long until there is, and whether this
// refusal is to be audited (the first of each second per key).
func (l *limiter) allow(key string, now time.Time) (bool, time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxBuckets {
			l.prune(now)
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(l.burst, b.tokens+el*l.rate)
		b.last = now
	}
	if b.tokens < 1 {
		wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
		logIt := b.refused.IsZero() || now.Sub(b.refused) >= time.Second
		if logIt {
			b.refused = now
		}
		return false, max(wait, time.Second), logIt
	}
	b.tokens--
	return true, 0, false
}

// prune drops the buckets that have refilled (they are equal to a new one) and, if every bucket is still in use,
// the least recently used ones. A dropped key starts again from a full bucket.
func (l *limiter) prune(now time.Time) {
	full := time.Duration(l.burst / l.rate * float64(time.Second))
	var oldest time.Time
	for k, b := range l.buckets {
		if now.Sub(b.last) >= full {
			delete(l.buckets, k)
		} else if oldest.IsZero() || b.last.Before(oldest) {
			oldest = b.last
		}
	}
	if len(l.buckets) < maxBuckets {
		return
	}
	for k, b := range l.buckets {
		if !b.last.After(oldest) {
			delete(l.buckets, k)
		}
	}
}
