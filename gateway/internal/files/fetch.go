package files

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// The handle fetch (25 Handles; GET /v1/files/{handle}). A handle is a deferred, re-decided fetch:
//
//  1. Claim: only a token of the creating access and chain (and DPoP key) may fetch; anyone else gets not_found. A handle
//     used up, expired or out of attempts is file_handle_gone. The attempt is counted first.
//  2. The full re-decision on the stored input with the current session, policy, connection status and approvals:
//     the op must still resolve for the requester (a disabled connection, a lost scope: file_policy_changed), its
//     Describe sends the metadata step again (purpose lookup), the canonical targets must be the stored ones
//     (file_changed), and the policy decides with the session's current taint. Allow passes; an ask passes only
//     when the handle's own approval satisfies it as its execution's re-decision would (same dh, still executing or
//     executed, its statement unexpired, every asking rule one it answered, the approver rule still held, and an
//     allow when decided as approved); anything else is file_policy_changed naming the outcome.
//  3. Run on the stored input in fetch mode (opruntime.WithFetch): the metadata step again (purpose check), the
//     binding, the fingerprint and the file route's bound parameters against the handle's (or its approval's)
//     bind (file_changed), then the file step's grant (counted against the approval's n), to the statement's broker.
//  4. The taint the content carries is committed to the requester's session before the first byte, then the
//     deliverer streams the bytes with the 25 Handles headers and the Repr-Digest trailer; a transfer the broker
//     ends early, or whose size or digest is off, is cut (no trailer, no clean end).
//  5. Audit: file.fetched with the outcome, bytes, digests, hosts, taint and the file step's grant and receipt, or
//     file.refused for a refusal; the handle's attempt is finished (delivered uses it up).

// HandleOpener is what the fetch needs of the handle store (*Handles).
type HandleOpener interface {
	core.FileHandles
	Open(ctx context.Context, wsp core.WorkspaceID, call core.CallID, sealed []byte) ([]byte, error)
	JKT(ctx context.Context, p core.Principal) (string, error)
}

// Runtime is what the fetch needs of the op runtime (*opruntime.Runtime).
type Runtime interface {
	Describe(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (core.Descriptor, string, error)
	Run(ctx context.Context, call core.RunRequest) (core.RunResult, error)
}

// OutboundChecker is the pipeline's step 4 (optional).
type OutboundChecker interface {
	CheckOutbound(ctx context.Context, d core.Descriptor, input json.RawMessage) error
}

// TaintFunc returns the taint a delivery carries, from the file's class and whether it is text-like (25 Taint): the
// gateway decides it from the screening and the author's trust. The default is the untrusted column: binary content
// high, text base.
type TaintFunc func(ctx context.Context, p core.Principal, meta kit.FileMeta, class core.FileClass, textLike bool) (core.Taint, error)

// DefaultTaint is the TaintFunc used when none is configured.
func DefaultTaint(_ context.Context, _ core.Principal, _ kit.FileMeta, class core.FileClass, _ bool) (core.Taint, error) {
	if class == core.FileClassText {
		return core.TaintBase, nil
	}
	return core.TaintHigh, nil
}

// ApprovalHolds re-checks a handle's approval against the fetch's ask (*approvals.Service): policy_denied when it no
// longer answers it.
type ApprovalHolds interface {
	FileFetchHolds(ctx context.Context, p core.Principal, id core.ApprovalID, dec core.Decision) error
}

// FetchConfig wires a Fetcher. Every field but Outbound, Namer, Taint and Clock is required.
type FetchConfig struct {
	Handles   HandleOpener
	Catalog   core.Catalog
	Runtime   Runtime
	Policy    core.PolicyEngine
	Approvals opruntime.FileApprovals
	Holds     ApprovalHolds
	Taints    core.TaintTracker // the session's current taint, and the commit before the first byte
	Deliverer core.FileDeliverer
	Sniffer   core.FileSniffer
	// Audit runs end in a transaction of the workspace and appends the entry it returns, in the same one.
	Audit    func(ctx context.Context, wsp core.WorkspaceID, end func(q *store.Queries) (core.AuditEntry, error)) error
	Namer    audit.FileNamer
	Outbound OutboundChecker
	Taint    TaintFunc
	Clock    core.Clock
	// Content applies the allowlist after the sniff and decides the binary floor of the taint (taint.go); it replaces
	// Taint when set.
	Content ContentGate
}

// Fetcher serves GET /v1/files/{handle}.
type Fetcher struct{ cfg FetchConfig }

// NewFetcher returns a Fetcher.
func NewFetcher(cfg FetchConfig) (*Fetcher, error) {
	if cfg.Handles == nil || cfg.Catalog == nil || cfg.Runtime == nil || cfg.Policy == nil || cfg.Approvals == nil ||
		cfg.Holds == nil || cfg.Taints == nil || cfg.Deliverer == nil || cfg.Sniffer == nil || cfg.Audit == nil {
		return nil, errors.New("files: Handles, Catalog, Runtime, Policy, Approvals, Holds, Taints, Deliverer, Sniffer and Audit are required")
	}
	if cfg.Taint == nil {
		cfg.Taint = DefaultTaint
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	return &Fetcher{cfg: cfg}, nil
}

// ErrCut is what Fetch returns when it failed after the response headers were written: the handler must abort the
// response (panic(http.ErrAbortHandler)) so the client sees a cut transfer, never a complete one.
var ErrCut error = cutError{}

type cutError struct{}

func (cutError) Error() string { return "files: transfer cut after the headers were sent" }

// FileCut marks the error for the HTTP layer (httpapi aborts the response on it).
func (cutError) FileCut() {}

// policyChanged is file_policy_changed (409) naming the new outcome.
func policyChanged(outcome string) error {
	return kelso.New(problem.FilePolicyChanged, outcome)
}

// notAllowed is the refusal of a fetch that policy no longer allows, or can't be asked about while the database is busy. What
// the managing app's ceiling leaves out keeps its own refusal, which says that only the operator can change it.
func notAllowed(d core.Decision) error {
	if d.DenyCode == string(problem.Transient) || d.DenyCode == string(problem.CeilingDenied) {
		return core.Denial(d)
	}
	return policyChanged(string(d.Outcome))
}

// fetch is the state of one fetch for its audit entries.
type fetch struct {
	f     *Fetcher
	p     core.Principal
	id    core.FileHandleID
	claim core.FileClaim
	in    opruntime.HandleInput
	op    string
	meta  *kit.FileMeta
	bind  string
	def   core.OpDef        // the resolved op (the screening's field map and filter configuration)
	fbind map[string]string // the file route's bound path parameters (the file's itm_ reference)
	blob  *blobSink         // An MCP resources/read (Fetcher.Blob) instead of an HTTP response
}

// Fetch serves one fetch of handle id by p into w. An error returned before anything was written is the caller's
// problem response; ErrCut means the headers went out and the response must be aborted.
func (f *Fetcher) Fetch(ctx context.Context, w http.ResponseWriter, p core.Principal, id core.FileHandleID) error {
	if p.Workspace == "" || len(p.Chain.IDs) == 0 {
		return kelso.New(problem.Unauthenticated, "")
	}
	jkt, err := f.cfg.Handles.JKT(ctx, p)
	if err != nil {
		return err
	}
	claim, err := f.cfg.Handles.Claim(ctx, p, id, jkt)
	if err != nil {
		return err
	}
	ft := &fetch{f: f, p: p, id: id, claim: claim}
	ctx = core.WithUsedSlots(core.WithCall(ctx, claim.Call), new(core.UsedSlots))
	err = ft.run(ctx, w)
	return err
}

func (ft *fetch) run(ctx context.Context, w http.ResponseWriter) error {
	cfg := ft.f.cfg
	p := ft.p
	wsp := p.Workspace
	pt, err := cfg.Handles.Open(ctx, wsp, ft.claim.Call, ft.claim.InputSealed)
	if err != nil {
		return ft.refuse(ctx, err, nil)
	}
	err = json.Unmarshal(pt, &ft.in)
	clear(pt)
	if err != nil || ft.in.Op == "" || ft.in.Connection == "" {
		return ft.refuse(ctx, kelso.New(problem.Internal, "handle input"), nil)
	}
	ft.op = ft.in.Op + "@" + itoa(ft.in.Version)
	// The re-decision: steps 2 to 5 of the call path on the stored input, now.
	if !p.HasScope(core.ScopeOpsRead) {
		if missing := core.MissingScope(p, core.ScopeOpsRead); missing.Code == problem.CeilingDenied {
			return ft.refuse(ctx, missing, nil)
		}
		return ft.refuse(ctx, policyChanged("insufficient_scope"), nil)
	}
	def, op, err := cfg.Catalog.Resolve(ctx, p, string(ft.in.Connection), ft.in.Op, ft.in.Version)
	if err != nil || op == nil {
		code := "not_found"
		if err != nil {
			code = string(kelso.CodeOf(err))
		}
		return ft.refuse(ctx, policyChanged(code), nil)
	}
	ft.def = def
	desc, _, err := cfg.Runtime.Describe(ctx, p, def, op, ft.in.Input)
	if err != nil {
		return ft.refuse(ctx, err, nil)
	}
	desc.Now = cfg.Clock.Now()
	if ft.blob != nil && desc.File != nil && desc.File.Size != nil && *desc.File.Size > ft.blob.max {
		return ft.refuse(ctx, kelso.New(problem.FileTooLargeForMCP, ""), nil) // before the file step
	}
	if !sameTargets(desc.Targets, ft.claim.Targets) {
		return ft.refuse(ctx, kelso.New(problem.FileChanged, "a target resolves differently than when the call was made"), nil)
	}
	if p.Session != "" {
		t, err := cfg.Taints.Current(ctx, wsp, p.Session)
		if err != nil {
			return ft.refuse(ctx, kelso.Wrap(problem.Internal, err, "session taint"), nil)
		}
		desc.Session.Taint = t
	}
	if cfg.Outbound != nil {
		if err := cfg.Outbound.CheckOutbound(ctx, desc, ft.in.Input); err != nil {
			return ft.refuse(ctx, policyChanged(string(kelso.CodeOf(err))), nil)
		}
	}
	dh, err := grant.DescriptorHash(string(wsp), string(def.Connection.ID), def.Op.ID+"@"+itoa(def.Op.Version), ft.in.Input)
	if err != nil {
		return ft.refuse(ctx, kelso.New(problem.Internal, "descriptor hash"), nil)
	}
	dec := cfg.Policy.Decide(ctx, desc, core.DecisionContext{Latest: true})
	rr := core.RunRequest{Call: ft.claim.Call, Descriptor: desc, Decision: dec, Def: def, Op: op, Input: ft.in.Input,
		DH: [32]byte(dh)}
	bind := ft.in.Bind
	switch dec.Outcome {
	case core.OutcomeAllow:
	case core.OutcomeAsk:
		// The handle's own approval satisfies the ask until its statement's exp, as the approval's execution
		// would be re-decided (approvals/execute.go): the same dh, every asking rule one the approval answered,
		// the approvals still satisfying the approver rule, and an allow when decided as approved.
		if ft.claim.Approval == "" {
			return ft.refuse(ctx, policyChanged(string(core.OutcomeAsk)), nil)
		}
		a, err := cfg.Approvals.FileApproval(ctx, wsp, ft.claim.Approval)
		switch {
		case err != nil && kelso.CodeOf(err) != problem.NotFound:
			return ft.refuse(ctx, err, nil)
		case err == nil && !a.Exp.IsZero() && !a.Exp.After(cfg.Clock.Now()):
			return ft.refuse(ctx, kelso.New(problem.FileHandleGone, ""), nil)
		case err != nil || !a.Usable || subtle.ConstantTimeCompare(a.DH, dh) != 1:
			return ft.refuse(ctx, policyChanged(string(core.OutcomeAsk)), nil)
		}
		if err := cfg.Holds.FileFetchHolds(ctx, p, ft.claim.Approval, dec); err != nil {
			if kelso.CodeOf(err) != problem.PolicyDenied {
				return ft.refuse(ctx, err, nil)
			}
			return ft.refuse(ctx, policyChanged(string(core.OutcomeAsk)), nil)
		}
		if again := cfg.Policy.Decide(ctx, desc, core.DecisionContext{Approved: true, Latest: true}); again.Outcome != core.OutcomeAllow {
			return ft.refuse(ctx, notAllowed(again), nil)
		}
		rr.Approval, rr.Broker, bind = ft.claim.Approval, a.Broker, a.Bind
	default:
		return ft.refuse(ctx, notAllowed(dec), nil)
	}
	fs := &opruntime.FetchState{Handle: ft.id, Attempt: ft.claim.Attempt, Fingerprint: ft.claim.Fingerprint,
		Bind: maps.Clone(bind)}
	if fs.Bind == nil {
		fs.Bind = map[string]string{}
	}
	_, err = cfg.Runtime.Run(opruntime.WithFetch(ctx, fs), rr)
	if fs.Binding != "" {
		ft.bind = fs.Binding
	}
	tr := fs.Transfer
	if err != nil {
		if fs.Meta.Name != "" {
			ft.meta = &fs.Meta
		}
		if tr != nil {
			tr.Close()
		}
		return ft.refuse(ctx, err, tr)
	}
	if tr == nil {
		// The op answered without a file step: a connector bug.
		return ft.refuse(ctx, kelso.New(problem.Internal, "the download op ran no file step"), nil)
	}
	defer tr.Close()
	ft.meta = &fs.Meta
	ft.fbind = fs.Bind
	return ft.deliver(ctx, w, tr)
}

// deliver sniffs the head, commits the taint, streams the bytes and audits the outcome.
func (ft *fetch) deliver(ctx context.Context, w http.ResponseWriter, tr *opruntime.Transfer) error {
	cfg := ft.f.cfg
	p := ft.p
	meta := *ft.meta
	head := make([]byte, core.FileSniffBytes)
	n, err := io.ReadFull(tr, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return ft.refuse(ctx, err, tr)
	}
	head = head[:n]
	safe, class, textLike := cfg.Sniffer.Class(meta.Type, head)
	var taint core.Taint
	if cfg.Content != nil {
		taint, err = cfg.Content.Gate(ctx, p, ft.def, meta, head)
	} else {
		taint, err = cfg.Taint(ctx, p, meta, class, textLike)
	}
	if err != nil {
		return ft.refuse(ctx, err, tr)
	}
	// The taint is committed before the first byte (and before the headers): the deliverer commits again, which
	// never lowers it. A failed commit sends nothing.
	if p.Session != "" {
		if err := cfg.Taints.RaiseRead(ctx, p, p.Session, taint); err != nil {
			return ft.refuse(ctx, kelso.Wrap(problem.Internal, err, "taint"), tr)
		}
		if err := cfg.Handles.MarkTainted(ctx, p.Workspace, ft.id); err != nil {
			return ft.refuse(ctx, err, tr)
		}
	}
	tw := &trackingWriter{ResponseWriter: w}
	src := &prefixSource{head: head, tr: tr}
	fd := core.FileDelivery{Workspace: p.Workspace, Session: p.Session, Taint: taint,
		Name: SanitizeName(meta.Name, ft.id), Type: safe, Class: class, TextLike: textLike, Size: meta.Size,
		Source: src, Principal: p, Def: ft.def, Meta: meta, Handle: ft.id, Call: ft.claim.Call, Item: ft.item(),
		Targets: ft.claim.Targets}
	var sent core.FileSent
	var derr error
	if ft.blob != nil {
		ft.blob.data, sent, derr = cfg.Deliverer.Blob(ctx, fd, ft.blob.max)
		ft.blob.typ, ft.blob.name, ft.blob.sent = safe, fd.Name, sent
	} else {
		sent, derr = cfg.Deliverer.HTTP(ctx, tw, fd)
	}
	if sent.Taint != "" {
		taint = sent.Taint
	}
	facts := audit.FileFacts{Deliver: kit.DeliverHandle, Name: meta.Name, TypeDeclared: kit.NormalizeMediaType(meta.Type),
		TypeSniffed: safe, Class: string(class), Size: tr.Bytes(), Hosts: tr.Hosts(), SHA256Source: tr.SourceSHA256(),
		Binding: ft.bind, Screened: sent.Transformed, Taint: taint}
	outcome := core.FileDelivered
	if derr != nil {
		outcome = core.FileFailed
		tr.Close()
	} else {
		facts.SHA256 = sent.SHA256[:]
	}
	octx, cancel := audit.Outlive(ctx) // the attempt ran: ended and logged though the caller went
	obj := audit.FileObject(octx, cfg.Namer, p.Workspace, facts)
	cancel()
	// The closing digest leaves only when this function returns without an error: a file whose end isn't recorded is cut
	// without it, and its attempt stays open, so the handle isn't fetched again.
	var closed error // the attempt had its end already
	if aerr := ft.record(ctx, audit.Ran, core.AuditCall, func(ctx context.Context, q *store.Queries) (core.AuditEntry, error) {
		failed, step, out := derr, tr.Step(), outcome
		switch err := cfg.Handles.FinishIn(ctx, q, p.Workspace, ft.id, ft.claim.Attempt, outcome); {
		case kelso.CodeOf(err) == problem.Conflict: // the attempt has its end already; the file step still needs its entry
			if failed == nil {
				closed, failed, out = err, err, core.FileFailed
			}
		case err != nil:
			return core.AuditEntry{}, err
		}
		if failed != nil {
			step.Status = "failed"
			if step.Refusal == "" {
				step.Refusal = string(kelso.CodeOf(failed))
			}
		}
		return audit.FileFetched(p.Workspace, ft.claim.Call, ft.id, out, step, obj, cfg.Clock.Now()), nil
	}); aerr != nil {
		if derr == nil {
			derr = aerr
		} else { // nothing whole was delivered: the entry is lost (and counted), but the handle can still be fetched
			octx, cancel := audit.Outlive(ctx)
			_ = cfg.Handles.Finish(octx, p.Workspace, ft.id, ft.claim.Attempt, outcome)
			cancel()
		}
	}
	if derr == nil {
		derr = closed
	}
	if derr == nil {
		return nil
	}
	if tw.wrote {
		return ErrCut
	}
	return derr
}

// refuse ends the attempt (refused, or failed when the file step reached a broker and failed there), audits it
// and returns err for the caller. Nothing has been written to the response.
func (ft *fetch) refuse(ctx context.Context, err error, tr *opruntime.Transfer) error {
	cfg := ft.f.cfg
	code := kelso.CodeOf(err)
	outcome := core.FileRefused
	if tr != nil && tr.Step().Status != "ok" && code != problem.FileTypeRefused {
		outcome = core.FileFailed
	}
	facts := audit.FileFacts{Deliver: kit.DeliverHandle, Size: -1, Binding: ft.bind}
	if ft.meta != nil {
		facts.TypeDeclared, facts.Size = kit.NormalizeMediaType(ft.meta.Type), ft.meta.Size
	}
	if tr != nil {
		facts.Hosts, facts.SHA256Source = tr.Hosts(), tr.SourceSHA256()
	}
	octx, cancel := audit.Outlive(ctx)
	obj := audit.FileObject(octx, nil, ft.p.Workspace, facts) // a refusal never names the file
	cancel()
	var e core.AuditEntry
	if tr != nil {
		// A file step reached a broker: file.fetched with the step, so reconcile matches its receipt.
		step := tr.Step()
		step.Refusal = string(code)
		e = audit.FileFetched(ft.p.Workspace, ft.claim.Call, ft.id, outcome, step, obj, cfg.Clock.Now())
	} else {
		e = audit.FileRefused(ft.p.Workspace, ft.claim.Call, ft.id, string(code), obj, cfg.Clock.Now())
	}
	write := audit.Ran
	if e.Event == audit.EventFileRefused {
		write = audit.Refused
	}
	if aerr := ft.record(ctx, write, e.Kind, func(ctx context.Context, q *store.Queries) (core.AuditEntry, error) {
		err := cfg.Handles.FinishIn(ctx, q, ft.p.Workspace, ft.id, ft.claim.Attempt, outcome)
		if kelso.CodeOf(err) == problem.Conflict {
			err = nil // the attempt has its end already
		}
		return e, err
	}); aerr != nil {
		// Nothing was delivered: the entry is lost (and counted), but the handle can still be fetched.
		octx, cancel := audit.Outlive(ctx)
		_ = cfg.Handles.Finish(octx, ft.p.Workspace, ft.id, ft.claim.Attempt, outcome)
		cancel()
		return &kelso.Error{Code: problem.Internal, Call: string(ft.claim.Call), Err: aerr}
	}
	ke := asKelso(err)
	ke.Call = string(ft.claim.Call)
	return ke
}

// record ends the attempt: end does so in q's transaction and returns its entry, which is written in the same one with
// the caller, the connection and op, also when the caller has gone. write is audit.Ran or audit.Refused.
func (ft *fetch) record(ctx context.Context, write func(context.Context, core.WorkspaceID, core.AuditKind, func(context.Context) error) error,
	kind core.AuditKind, end func(ctx context.Context, q *store.Queries) (core.AuditEntry, error)) error {
	return write(ctx, ft.p.Workspace, kind, func(ctx context.Context) error {
		return ft.f.cfg.Audit(ctx, ft.p.Workspace, func(q *store.Queries) (core.AuditEntry, error) {
			e, err := end(ctx, q)
			if err != nil {
				return e, err
			}
			e = audit.WithCaller(e, ft.p, ft.in.Connection, ft.op)
			if e.Fields["handle"] == nil {
				e.Fields["handle"] = string(ft.id)
			}
			return e, nil
		})
	})
}

func asKelso(err error) *kelso.Error {
	var ke *kelso.Error
	if errors.As(err, &ke) {
		c := *ke
		return &c
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// trackingWriter records whether anything was written.
type trackingWriter struct {
	http.ResponseWriter
	wrote bool
}

func (t *trackingWriter) WriteHeader(code int) {
	t.wrote = true
	t.ResponseWriter.WriteHeader(code)
}

func (t *trackingWriter) Write(b []byte) (int, error) {
	t.wrote = true
	return t.ResponseWriter.Write(b)
}

// Flush passes flushes through, so the deliverer can push chunks as they arrive.
func (t *trackingWriter) Flush() {
	if f, ok := t.ResponseWriter.(http.Flusher); ok {
		t.wrote = true
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (t *trackingWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// prefixSource replays the sniffed head before the rest of the transfer.
type prefixSource struct {
	head []byte
	tr   *opruntime.Transfer
}

func (s *prefixSource) Read(p []byte) (int, error) {
	if len(s.head) > 0 {
		n := copy(p, s.head)
		s.head = s.head[n:]
		return n, nil
	}
	return s.tr.Read(p)
}

func (s *prefixSource) Trailer() (core.FileTrailer, bool) {
	if len(s.head) > 0 {
		return core.FileTrailer{}, false
	}
	return s.tr.Trailer()
}

// sameTargets compares canonical targets as sets per field; an absent field equals an empty one.
func sameTargets(a, b map[string][]string) bool {
	norm := func(m map[string][]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			if len(v) == 0 {
				continue
			}
			s := slices.Clone(v)
			slices.Sort(s)
			out[k] = strings.Join(slices.Compact(s), "\x00")
		}
		return out
	}
	return maps.Equal(norm(a), norm(b))
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Approvals implements opruntime.FileApprovals over the approvals tables (queries/files.sql).
type Approvals struct {
	Tx    TxFunc
	Clock core.Clock
}

var _ opruntime.FileApprovals = Approvals{}

func (a Approvals) now() time.Time {
	if a.Clock == nil {
		return time.Now()
	}
	return a.Clock.Now()
}

// FileApproval implements opruntime.FileApprovals.
func (a Approvals) FileApproval(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (opruntime.FileApproval, error) {
	var out opruntime.FileApproval
	err := a.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.FileApproval(ctx, string(wsp), string(id))
		if err != nil {
			return internal("approval", err)
		}
		if len(rows) == 0 {
			return kelso.New(problem.NotFound, "approval")
		}
		r := rows[0]
		bind := map[string]string{}
		if len(r.Bind) > 0 && !bytes.Equal(r.Bind, []byte("null")) {
			if err := json.Unmarshal(r.Bind, &bind); err != nil {
				return internal("approval bind", err)
			}
		}
		out = opruntime.FileApproval{DH: r.Dh, Bind: bind, Broker: core.BrokerID(r.BrokerID), Exp: r.Exp,
			Usable: (r.Status == string(core.ApprovalExecuting) || r.Status == string(core.ApprovalExecuted)) &&
				r.GrantsUsed < r.N && r.Exp.After(a.now())}
		return nil
	})
	return out, err
}

// UseFileGrant implements opruntime.FileApprovals.
func (a Approvals) UseFileGrant(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) error {
	return a.Tx(ctx, wsp, func(q *store.Queries) error {
		n, err := q.FileApprovalUseGrant(ctx, string(wsp), string(id), a.now())
		if err != nil {
			return internal("use grant", err)
		}
		if n != 1 {
			return kelso.New(problem.ApprovalClosed, "grants used up or statement expired")
		}
		return nil
	})
}

// item is the file's itm_ reference for the deliverer to record, "" when it can't be formed.
func (ft *fetch) item() core.Ref {
	if ft.def.Connection.ID == "" {
		return ""
	}
	ref, err := FileItemRef(ft.def, ft.fbind)
	if err != nil {
		return ""
	}
	return ref
}

// blobSink is where an MCP resources/read takes the content (Fetcher.Blob).
type blobSink struct {
	max  int64
	data []byte
	typ  string
	name string
	sent core.FileSent
}

// Blob is a fetch of handle id by p for an MCP resources/read (25 The remote MCP surface): the same claim,
// re-decision, file step, taint commit and audit as Fetch, with the content returned in memory up to max bytes.
// A file whose metadata declares more is file_too_large_for_mcp before the file step; one that turns out larger is
// file_too_large_for_mcp too, after the taint commit. The type is the safe type, or text/plain when the content
// was withheld or transformed.
func (f *Fetcher) Blob(ctx context.Context, p core.Principal, id core.FileHandleID, max int64) (Blob, error) {
	if p.Workspace == "" || len(p.Chain.IDs) == 0 {
		return Blob{}, kelso.New(problem.Unauthenticated, "")
	}
	jkt, err := f.cfg.Handles.JKT(ctx, p)
	if err != nil {
		return Blob{}, err
	}
	claim, err := f.cfg.Handles.Claim(ctx, p, id, jkt)
	if err != nil {
		return Blob{}, err
	}
	sink := &blobSink{max: max}
	ft := &fetch{f: f, p: p, id: id, claim: claim, blob: sink}
	ctx = core.WithUsedSlots(core.WithCall(ctx, claim.Call), new(core.UsedSlots))
	if err := ft.run(ctx, discardWriter{}); err != nil {
		return Blob{}, err
	}
	b := Blob{Data: sink.data, Type: sink.typ, Name: sink.name, Sent: sink.sent}
	if sink.sent.Withheld || sink.sent.Transformed {
		b.Type = "text/plain; charset=utf-8"
	}
	return b, nil
}

// Blob is the content of a resources/read.
type Blob struct {
	Data []byte
	Type string // the safe type
	Name string // the sanitised name
	Sent core.FileSent
}

// discardWriter stands in for the response of a blob fetch; nothing is written to it.
type discardWriter struct{}

func (discardWriter) Header() http.Header         { return http.Header{} }
func (discardWriter) Write(b []byte) (int, error) { return len(b), nil }
func (discardWriter) WriteHeader(int)             {}
