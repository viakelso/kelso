package fakes

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// Compile-time checks that every fake implements its port.
var (
	_ core.Authenticator   = (*Authenticator)(nil)
	_ core.PasskeyKeys     = (*PasskeyKeys)(nil)
	_ core.TokenService    = (*TokenService)(nil)
	_ core.PolicyEngine    = (*PolicyEngine)(nil)
	_ core.ApprovalService = (*ApprovalService)(nil)
	_ core.AuditLog        = (*AuditLog)(nil)
	_ core.AuditReader     = (*AuditLog)(nil)
	_ core.ContentFilter   = (*ContentFilter)(nil)
	_ core.BrokerRouter    = (*BrokerRouter)(nil)
	_ core.Catalog         = (*Catalog)(nil)
	_ core.OpRuntime       = (*OpRuntime)(nil)
	_ core.Clock           = (*Clock)(nil)
)

// Clock is a settable clock.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a clock at t.
func NewClock(t time.Time) *Clock { return &Clock{now: t} }

// Now implements core.Clock.
func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

// Authenticator authenticates every request as Principal unless Func is set. Header "X-Fake-Unauthenticated"
// forces unauthenticated.
type Authenticator struct {
	Principal core.Principal
	Func      func(r *http.Request) (core.Principal, error)
	StepUp    func(p core.Principal, requestHash [32]byte, a core.StepUpAssertion) error
	// Shown is what a verified step-up over the request hash showed, from the gateway's state (authn's
	// StepUpDetails lines): a change that compares it (core.ShownMatches) applies only when it derives the same.
	Shown func(requestHash [32]byte) []string
}

// Authenticate implements core.Authenticator.
func (a *Authenticator) Authenticate(_ context.Context, r *http.Request) (core.Principal, error) {
	if a.Func != nil {
		return a.Func(r)
	}
	if r.Header.Get("X-Fake-Unauthenticated") != "" {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	return a.Principal, nil
}

// VerifyStepUp implements core.Authenticator; without StepUp it requires a non-empty challenge id. A verified
// step-up hands on what it showed (core.VerifiedStepUpShown) as Shown gives it for the request hash: none without
// Shown.
func (a *Authenticator) VerifyStepUp(ctx context.Context, p core.Principal, h [32]byte, as core.StepUpAssertion) error {
	if a.StepUp != nil {
		if err := a.StepUp(p, h, as); err != nil {
			return err
		}
	} else if as.ChallengeID == "" {
		return kelso.New(problem.StepUpRequired, "")
	}
	var shown []string
	if a.Shown != nil {
		shown = a.Shown(h)
	}
	core.VerifiedStepUpShown(ctx, shown)
	return nil
}

// PasskeyKeys serves keys from a map keyed by string(credentialID).
type PasskeyKeys struct {
	mu   sync.Mutex
	Keys map[string]core.PasskeyKey
}

// Add registers a key.
func (p *PasskeyKeys) Add(credentialID []byte, k core.PasskeyKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Keys == nil {
		p.Keys = map[string]core.PasskeyKey{}
	}
	p.Keys[string(credentialID)] = k
}

// PublicKey implements core.PasskeyKeys.
func (p *PasskeyKeys) PublicKey(_ context.Context, _ core.WorkspaceID, credentialID []byte) (core.PasskeyKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k, ok := p.Keys[string(credentialID)]
	if !ok || k.Removed {
		return core.PasskeyKey{}, kelso.New(problem.NotFound, "passkey")
	}
	return k, nil
}

// TokenService maps access tokens to principals and tracks revoked families.
type TokenService struct {
	// Refuse, when set, is CheckLineage's answer: the requester's login no longer covers the request.
	Refuse  error
	mu      sync.Mutex
	Tokens  map[string]core.Principal
	Revoked map[core.FamilyID]bool
	Epoch   int64          // Principal.ManagedEpoch as CheckLineage answers it
	Lowered int64          // Principal.ManagedNarrowings as CheckLineage answers it
	Stated  bool           // Principal.WithoutAgent as CheckLineage answers it: what is stated of the login now
	Session core.SessionID // if set, the one that CheckLineage says the requester is in now
}

// Issue registers a token for a principal.
func (t *TokenService) Issue(token string, p core.Principal) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Tokens == nil {
		t.Tokens = map[string]core.Principal{}
	}
	t.Tokens[token] = p
}

// VerifyAccess implements core.TokenService. DPoP is accepted when the header is non-empty.
func (t *TokenService) VerifyAccess(_ context.Context, req core.AccessRequest) (core.Principal, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.Tokens[req.Token]
	if !ok || t.Revoked[p.Family] {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	if req.Scheme == "DPoP" && req.DPoP == "" {
		return core.Principal{}, kelso.New(problem.InvalidDPoP, "")
	}
	p.DPoP = req.Scheme == "DPoP"
	return p, nil
}

// CheckLineage implements core.TokenService.
func (t *TokenService) CheckLineage(_ context.Context, _ core.WorkspaceID, fam core.FamilyID, d core.Descriptor) (core.Principal, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Revoked[fam] {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "family revoked")
	}
	if t.Refuse != nil {
		return core.Principal{}, t.Refuse
	}
	if t.Session != "" {
		d.Principal.Session = t.Session
	}
	d.Principal.ManagedEpoch, d.Principal.ManagedNarrowings = t.Epoch, t.Lowered
	d.Principal.WithoutAgent = t.Stated
	return d.Principal, nil
}

// RevokeFamily implements core.TokenService.
func (t *TokenService) RevokeFamily(_ context.Context, _ core.WorkspaceID, fam core.FamilyID, _ string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Revoked == nil {
		t.Revoked = map[core.FamilyID]bool{}
	}
	t.Revoked[fam] = true
	return nil
}

// PolicyEngine returns Decision for every descriptor, or Func's result. Reads are allowed and writes asked by
// default, with critical ops floored to a human ask.
type PolicyEngine struct {
	Func func(d core.Descriptor, dc core.DecisionContext) core.Decision
}

// Decide implements core.PolicyEngine.
func (e *PolicyEngine) Decide(_ context.Context, d core.Descriptor, dc core.DecisionContext) core.Decision {
	if e.Func != nil {
		return e.Func(d, dc)
	}
	dec := core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"fake-reads"}, Taint: d.Session.Taint}
	if d.Op != nil && d.Op.Kind == "write" {
		dec = core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"fake-writes-ask"}, Taint: d.Session.Taint,
			Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: 24 * time.Hour}
		if d.Op.Critical() {
			dec.Floor = true
			dec.Approvers.HumanOnly = true
		}
		if dc.Approved {
			dec.Outcome = core.OutcomeAllow
		}
	}
	return dec
}

// Explain implements core.PolicyEngine.
func (e *PolicyEngine) Explain(ctx context.Context, d core.Descriptor, dc core.DecisionContext) (core.Explanation, error) {
	dec := e.Decide(ctx, d, dc)
	x := core.Explanation{Decision: dec}
	for _, r := range dec.Rules {
		x.Matched = append(x.Matched, core.RuleExplanation{ID: r, Outcome: dec.Outcome})
	}
	return x, nil
}

// ApprovalService is an in-memory state machine with the transitions of 08, minus evidence verification: any
// non-empty Evidence approves.
type ApprovalService struct {
	mu    sync.Mutex
	Clock core.Clock
	// CountGrants lets an approval sign only as many grants as its hold asked for, as the gateway does.
	CountGrants bool
	// Recording, when set, reports that the result of an ended approval isn't stored yet: until then a wait reads it as
	// executing, as the gateway does (approvals.Config.Recording).
	Recording func(core.WorkspaceID, core.ApprovalID) bool
	approvals map[core.ApprovalID]*fakeApproval
}

type fakeApproval struct {
	a     core.Approval
	d     core.Descriptor
	input json.RawMessage
	dh    [32]byte
	rh    []byte
	locks []string
	n     int  // grants left
	read  bool // a long read that goes on
}

func (s *ApprovalService) now() time.Time {
	if s.Clock != nil {
		return s.Clock.Now()
	}
	return time.Now()
}

// Hold implements core.ApprovalService.
func (s *ApprovalService) Hold(_ context.Context, h core.HoldRequest) (core.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.approvals == nil {
		s.approvals = map[core.ApprovalID]*fakeApproval{}
	}
	for _, fa := range s.approvals {
		if fa.a.Status == core.ApprovalPending && fa.dh == h.DH && fa.a.Requester.Root() == h.Descriptor.Principal.Root() &&
			fa.a.App == core.AppID(h.Descriptor.Principal.App) {
			a := fa.a
			a.Preview = kit.Preview{}
			return a, nil
		}
	}
	if o := h.Descriptor.Op; o != nil && o.Wire == manifest.WireSingle && (o.Kind != manifest.KindRead || h.Descriptor.Tier != core.TierOp) &&
		h.RH == nil {
		return core.Approval{}, kelso.New(problem.InvalidInput, "rh is required for wire:single ops")
	}
	if !h.Origin.Stated() || !h.Origin.NoService && h.Origin.Connection != h.Descriptor.Connection.ID {
		return core.Approval{}, kelso.New(problem.Internal, "hold: what the preview came by isn't stated")
	}
	exp := h.Decision.ExpiresIn
	if exp == 0 {
		exp = 24 * time.Hour
	}
	op := ""
	if h.Descriptor.Op != nil {
		op = h.Descriptor.Op.ID // as op@version when it has one, as the gateway records it
		if h.Descriptor.Op.Version > 0 {
			op += "@" + strconv.Itoa(h.Descriptor.Op.Version)
		}
	}
	a := core.Approval{
		ID: core.ApprovalID(ids.New(ids.PrefixApproval)), Workspace: h.Descriptor.Workspace, Call: h.Call,
		Requester: h.Descriptor.Principal.Chain, App: core.AppID(h.Descriptor.Principal.App), Session: h.Descriptor.Session.ID,
		Connection: h.Descriptor.Connection.ID,
		Op:         op, Tier: h.Descriptor.Tier, Summary: h.Summary, Preview: h.Preview, Bind: h.Bind, Rules: h.Decision.Rules,
		Approvers: h.Decision.Approvers, Quorum: 1, Status: core.ApprovalPending, CreatedAt: s.now(), ExpiresAt: s.now().Add(exp),
		Taint: h.Descriptor.Session.Taint, ConfMax: h.Descriptor.Session.ConfMax,
		Categories: slices.Clone(h.Decision.Categories), DecidedAs: slices.Clone(h.Decision.DecidedAs), DH: h.DH, Origin: h.Origin,
	}
	if h.Descriptor.Op != nil {
		a.Effects, a.Critical = h.Descriptor.Op.Effects, h.Descriptor.Op.Critical()
	}
	s.approvals[a.ID] = &fakeApproval{a: a, d: h.Descriptor, input: h.Input, dh: h.DH, rh: slices.Clone(h.RH),
		locks: slices.Clone(h.Locks), n: max(1, h.N), read: h.LongRead}
	a.Preview = kit.Preview{}
	return a, nil
}

func (s *ApprovalService) get(id core.ApprovalID) (*fakeApproval, error) {
	fa, ok := s.approvals[id]
	if !ok {
		return nil, kelso.New(problem.NotFound, "approval")
	}
	if fa.a.Status == core.ApprovalPending && !s.now().Before(fa.a.ExpiresAt) {
		fa.a.Status = core.ApprovalExpired
		fa.input = nil
	}
	return fa, nil
}

// Get implements core.ApprovalService.
func (s *ApprovalService) Get(_ context.Context, _ core.WorkspaceID, id core.ApprovalID) (core.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.get(id)
	if err != nil {
		return core.Approval{}, err
	}
	return fa.a, nil
}

// View implements core.ApprovalService: the requester's chain sees the approval without its preview; anyone else
// in the workspace may decide it (the fake has no approver specs) and sees everything.
func (s *ApprovalService) View(_ context.Context, p core.Principal, id core.ApprovalID) (core.ApprovalView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.get(id)
	if err != nil || fa.a.Workspace != p.Workspace {
		return core.ApprovalView{}, kelso.New(problem.NotFound, "approval")
	}
	return s.view(p, fa), nil
}

func (s *ApprovalService) view(p core.Principal, fa *fakeApproval) core.ApprovalView {
	a := fa.a
	// The requester's chain sees its request but doesn't decide it, except its root user, who approves their own
	// agents' requests as the gateway lets them.
	if fa.a.Requester.Contains(p.ID) && p.ID != fa.a.Requester.Root() {
		a.Preview = kit.Preview{}
		return core.ApprovalView{Approval: a}
	}
	open := a.Status == core.ApprovalPending || a.Status == core.ApprovalApproved
	return core.ApprovalView{Approval: a, CanDecide: open, ByPasskey: open}
}

// MayDecide implements core.ApprovalService with View's rule: anyone but the requester's chain below its root.
func (s *ApprovalService) MayDecide(_ context.Context, p core.Principal, id core.ApprovalID) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.get(id)
	if err != nil || fa.a.Workspace != p.Workspace {
		return false, nil //nolint:nilerr // an approval that doesn't exist
	}
	return !fa.a.Requester.Contains(p.ID) || p.ID == fa.a.Requester.Root(), nil
}

// List implements core.ApprovalService.
func (s *ApprovalService) List(_ context.Context, p core.Principal, f core.ApprovalFilter) ([]core.ApprovalView, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.ApprovalView
	for id := range s.approvals {
		fa, _ := s.get(id)
		a := fa.a
		if a.Workspace != p.Workspace || len(f.Status) > 0 && !containsStatus(f.Status, a.Status) {
			continue
		}
		opID, _, _ := strings.Cut(a.Op, "@")
		if f.Connection != "" && a.Connection != f.Connection || f.Op != "" && a.Op != f.Op && opID != f.Op ||
			f.Requester != "" && !a.Requester.Contains(f.Requester) || !f.Since.IsZero() && a.CreatedAt.Before(f.Since) ||
			!f.Until.IsZero() && !a.CreatedAt.Before(f.Until) {
			continue
		}
		v := s.view(p, fa)
		v.CanDecide = v.CanDecide && a.Status == core.ApprovalPending
		v.ByPasskey = v.ByPasskey && a.Status == core.ApprovalPending
		// The fake's reasons to approve alone (30 Approving in bulk): another member's request, a tainted session,
		// a risky action kept to one touch each.
		switch {
		case !v.CanDecide:
		case a.Requester.Root() != p.Root():
			v.SingleReason = core.SingleNotOwn
		case a.Taint != core.TaintNone:
			v.SingleReason = core.SingleTaint
		case a.Approvers.OneTouch:
			v.SingleReason = core.SingleHighRisk
		}
		if v.Approval.Group.Key == "" {
			action, _, _ := strings.Cut(a.Op, "@")
			v.Approval.Group = core.ApprovalGroup{Key: "grp_" + string(a.Connection) + "_" + action, Connection: a.Connection,
				ConnectionLabel: a.ConnectionLabel, Action: action}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Approval.CreatedAt.After(out[j].Approval.CreatedAt) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, "", nil
}

func containsStatus(list []core.ApprovalStatus, s core.ApprovalStatus) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Statement implements core.ApprovalService with an opaque statement (the ids joined).
func (s *ApprovalService) Statement(_ context.Context, _ core.Principal, list []core.ApprovalID) (core.StatementToSign, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var st []byte
	for _, id := range list {
		if _, err := s.get(id); err != nil {
			return core.StatementToSign{}, err
		}
		st = append(st, id...)
	}
	return core.StatementToSign{Statement: st, ChallengeID: ids.New(ids.PrefixConfirmChallenge), Broker: "brk_fake",
		ExpiresAt: s.now().Add(10 * time.Minute)}, nil
}

// Decide implements core.ApprovalService.
func (s *ApprovalService) Decide(_ context.Context, p core.Principal, in core.DecisionInput) (core.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last core.Approval
	for _, id := range in.IDs {
		fa, err := s.get(id)
		if err != nil {
			return core.Approval{}, err
		}
		if fa.a.Status != core.ApprovalPending {
			return core.Approval{}, kelso.New(problem.ApprovalClosed, string(fa.a.Status))
		}
		if fa.a.Requester.Contains(p.ID) && p.ID != fa.a.Requester.Root() {
			return core.Approval{}, kelso.New(problem.PolicyDenied, "own chain")
		}
		switch in.Verdict {
		case "approve", "answer":
			if len(in.Evidence) == 0 {
				return core.Approval{}, kelso.New(problem.StepUpRequired, "evidence")
			}
			fa.a.Status = core.ApprovalApproved
		case "deny":
			fa.a.Status = core.ApprovalDenied
			fa.input = nil
		default:
			return core.Approval{}, kelso.New(problem.InvalidInput, "verdict")
		}
		fa.a.Decisions = append(fa.a.Decisions, core.ApprovalDecision{By: p.ID, Level: p.Level, Verdict: in.Verdict, Comment: in.Comment, At: s.now()})
		last = fa.a
	}
	return last, nil
}

// Cancel implements core.ApprovalService.
func (s *ApprovalService) Cancel(_ context.Context, p core.Principal, id core.ApprovalID, _ string) (core.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.cancel(id)
	if err != nil {
		return core.Approval{}, err
	}
	return s.view(p, fa).Approval, nil
}

// Withdraw implements core.ApprovalService.
func (s *ApprovalService) Withdraw(_ context.Context, _ core.WorkspaceID, id core.ApprovalID, _, _ string) (core.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.cancel(id)
	if err != nil {
		return core.Approval{}, err
	}
	return fa.a, nil
}

func (s *ApprovalService) cancel(id core.ApprovalID) (*fakeApproval, error) {
	fa, err := s.get(id)
	if err != nil {
		return nil, err
	}
	if fa.a.Status != core.ApprovalPending {
		return nil, kelso.New(problem.ApprovalClosed, string(fa.a.Status))
	}
	fa.a.Status, fa.input = core.ApprovalCancelled, nil
	return fa, nil
}

// Wait implements core.ApprovalService by polling every 10 ms.
func (s *ApprovalService) Wait(ctx context.Context, p core.Principal, id core.ApprovalID, timeout time.Duration) (core.Approval, core.ApprovalAccess, error) {
	deadline := time.Now().Add(timeout)
	for {
		a, err := s.Get(ctx, p.Workspace, id)
		if err == nil && s.Recording != nil && s.Recording(p.Workspace, id) {
			a.Status, a.Result = core.ApprovalExecuting, nil
		}
		if err != nil || (a.Status != core.ApprovalPending && a.Status != core.ApprovalApproved && a.Status != core.ApprovalExecuting) || time.Now().After(deadline) {
			decides, _ := s.MayDecide(ctx, p, id)
			return a, core.ApprovalAccess{Principal: p, Decides: decides, Connection: true}, err
		}
		select {
		case <-ctx.Done():
			return a, core.ApprovalAccess{Principal: p}, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Claim implements core.ApprovalService (compare-and-set approved → executing).
func (s *ApprovalService) Claim(_ context.Context, _ core.WorkspaceID, id core.ApprovalID) (core.Claimed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.get(id)
	if err != nil {
		return core.Claimed{}, err
	}
	if fa.a.Status != core.ApprovalApproved {
		return core.Claimed{}, kelso.New(problem.ApprovalClosed, string(fa.a.Status))
	}
	fa.a.Status = core.ApprovalExecuting
	return core.Claimed{Approval: fa.a, Descriptor: fa.d, Input: fa.input, RH: slices.Clone(fa.rh)}, nil
}

// Finish implements core.ApprovalService.
func (s *ApprovalService) Finish(_ context.Context, _ core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.get(id)
	if err != nil {
		return err
	}
	if fa.a.Status != core.ApprovalExecuting {
		return kelso.New(problem.ApprovalClosed, string(fa.a.Status))
	}
	fa.a.Status, fa.input = r.Status, nil
	fa.a.Result = &r
	return nil
}

// FinishIn implements core.ApprovalService. The fake has no transaction: the end counts at once.
func (s *ApprovalService) FinishIn(ctx context.Context, _ *store.Queries, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) (func(context.Context), error) {
	switch err := s.Finish(ctx, wsp, id, r); {
	case kelso.CodeOf(err) == problem.ApprovalClosed:
		return nil, nil
	case err != nil:
		return nil, err
	}
	return func(context.Context) {}, nil
}

// UseGrant implements core.ApprovalService: any executing approval may sign grants, within CountGrants.
func (s *ApprovalService) UseGrant(_ context.Context, _ core.WorkspaceID, id core.ApprovalID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.get(id)
	if err != nil {
		return err
	}
	if fa.a.Status != core.ApprovalExecuting {
		return kelso.New(problem.ApprovalExpired, string(fa.a.Status))
	}
	if s.CountGrants && fa.n == 0 {
		return kelso.New(problem.ApprovalClosed, "grants used up")
	}
	fa.n--
	return nil
}

// CoversPage implements core.ApprovalService: the read goes on for the principal that asked, on the
// same known account, and any decision counts.
func (s *ApprovalService) CoversPage(_ context.Context, id core.ApprovalID, d core.Descriptor, asked core.Decision, _ bool) (core.Decision, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.get(id)
	if err != nil || !fa.read || fa.a.Status != core.ApprovalExecuted || !slices.Equal(fa.a.Requester.IDs, d.Principal.Chain.IDs) ||
		fa.d.Connection.AccountKey == "" || fa.d.Connection.AccountKey != d.Connection.AccountKey {
		return asked, false, nil //nolint:nilerr // an approval that doesn't exist
	}
	asked.Outcome = core.OutcomeAllow
	return asked, true, nil
}

// EndRead implements core.ApprovalService. The fake has no transaction: it counts at once.
func (s *ApprovalService) EndRead(_ context.Context, _ *store.Queries, id core.ApprovalID, p core.Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fa, err := s.get(id); err == nil && slices.Equal(fa.a.Requester.IDs, p.Chain.IDs) {
		fa.read = false
	}
	return nil
}

// ReturnGrant implements core.ApprovalService.
func (s *ApprovalService) ReturnGrant(_ context.Context, _ core.WorkspaceID, id core.ApprovalID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fa, err := s.get(id)
	if err == nil {
		fa.n++
	}
	return err
}

// Sweep implements core.ApprovalService: pending approvals past their expiry become expired.
func (s *ApprovalService) Sweep(_ context.Context, wsp core.WorkspaceID) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, fa := range s.approvals {
		was := fa.a.Status
		if fa.a.Workspace != wsp {
			continue
		}
		if _, err := s.get(id); err != nil {
			return n, err
		}
		if was != fa.a.Status {
			n++
		}
	}
	return n, nil
}

// Recover implements core.ApprovalService: approvals left executing become unknown.
func (s *ApprovalService) Recover(_ context.Context, wsp core.WorkspaceID) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, fa := range s.approvals {
		if fa.a.Workspace == wsp && fa.a.Status == core.ApprovalExecuting {
			fa.a.Status, fa.input = core.ApprovalUnknown, nil
			fa.a.Result = &core.ExecutionResult{Status: core.ApprovalUnknown, Code: "restarted"}
			n++
		}
	}
	return n, nil
}

// AuditLog records entries in memory, in append order, with gapless sequence numbers.
type AuditLog struct {
	// Fail returns why an entry can't be written, nil for one that can. Optional, set before use.
	Fail func(core.AuditEntry) error

	mu      sync.Mutex
	entries []core.AuditEntry
}

// ReservedAuditFields are the members the real audit log writes itself (audit.Reserved; the fakes test keeps the
// two in step): an entry whose Fields set one is refused, as the real log refuses it.
var ReservedAuditFields = []string{"v", "kind", "event", "time", "tenant", "seq"}

// Append implements core.AuditLog; q may be nil. Like the real log, it refuses Fields that set a reserved member.
func (l *AuditLog) Append(ctx context.Context, _ *store.Queries, e core.AuditEntry) error {
	if l.Fail != nil {
		if err := l.Fail(e); err != nil {
			return err
		}
	}
	for _, k := range ReservedAuditFields {
		if _, ok := e.Fields[k]; ok {
			return fmt.Errorf("fakes: audit entry %s: field %q is reserved", e.Event, k)
		}
	}
	if via, ok := core.AdminViaFrom(ctx); ok {
		// As audit.Log: an admin change made by a change set or in setup mode names it.
		f := maps.Clone(e.Fields)
		if f == nil {
			f = map[string]any{}
		}
		if _, set := f["via"]; !set {
			f["via"] = via
		}
		e.Fields = f
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, e)
	return nil
}

// Entries returns a copy of every appended entry.
func (l *AuditLog) Entries() []core.AuditEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]core.AuditEntry(nil), l.entries...)
}

// Checkpoint implements core.AuditLog with an unsigned checkpoint.
func (l *AuditLog) Checkpoint(_ context.Context, wsp core.WorkspaceID) (core.Checkpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return core.Checkpoint{Origin: "fake/" + string(wsp), TreeSize: uint64(len(l.entries))}, nil
}

// Verify implements core.AuditLog (always OK).
func (l *AuditLog) Verify(_ context.Context, _ core.WorkspaceID, from, to uint64) (core.VerifyReport, error) {
	return core.VerifyReport{From: from, To: to, OK: true}, nil
}

// List implements core.AuditReader over the appended entries (seq = append order; no hashes, no filters but kind).
func (l *AuditLog) List(_ context.Context, wsp core.WorkspaceID, q core.AuditQuery) (core.AuditPage, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	page := core.AuditPage{Items: []core.AuditRecord{}, Complete: true}
	for i, e := range l.entries {
		seq := uint64(i) + 1
		if seq <= q.SinceSeq || e.Workspace != wsp || (q.Kind != "" && e.Kind != q.Kind) ||
			!q.Since.IsZero() && e.Time.Before(q.Since) || !q.Until.IsZero() && !e.Time.Before(q.Until) {
			continue
		}
		body, err := json.Marshal(e)
		if err != nil {
			return core.AuditPage{}, err
		}
		page.Items = append(page.Items, core.AuditRecord{Seq: seq, Kind: e.Kind, Time: e.Time, Entry: body, State: "present"})
	}
	return page, nil
}

// Erase implements core.AuditReader (not supported by the fake).
func (l *AuditLog) Erase(context.Context, core.WorkspaceID, uint64, core.PrincipalID, string) error {
	return kelso.New(problem.NotFound, "fake audit log")
}

// LatestCheckpoint implements core.AuditReader.
func (l *AuditLog) LatestCheckpoint(ctx context.Context, wsp core.WorkspaceID) (core.Checkpoint, error) {
	return l.Checkpoint(ctx, wsp)
}

// InclusionProof implements core.AuditReader with an empty proof.
func (l *AuditLog) InclusionProof(_ context.Context, _ core.WorkspaceID, seq, size uint64) (core.AuditProof, error) {
	return core.AuditProof{LeafIndex: seq - 1, TreeSize: size, Hashes: [][]byte{}}, nil
}

// ConsistencyProof implements core.AuditReader with an empty proof.
func (l *AuditLog) ConsistencyProof(_ context.Context, _ core.WorkspaceID, from, to uint64) (core.AuditProof, error) {
	return core.AuditProof{From: from, To: to, Hashes: [][]byte{}}, nil
}

// ApprovalEvidence implements core.AuditReader with no decisions.
func (l *AuditLog) ApprovalEvidence(_ context.Context, _ core.WorkspaceID, apr core.ApprovalID) (core.ApprovalEvidence, error) {
	return core.ApprovalEvidence{Approval: apr, Decisions: []core.ApprovalDecisionEvidence{}, Passkeys: []core.AuditRecord{}, AppKeys: []core.AuditRecord{}}, nil
}

// ContentFilter passes output through unchanged with an empty screening block, or calls Func.
type ContentFilter struct {
	Func func(conn screen.Connection, op screen.Op, fm screen.FieldMap, output []byte) (screen.FilteredOutput, screen.Screening)
	// Under, when set, is told the workspace whose settings each call is screened under.
	Under func(wsp core.WorkspaceID)
}

// FilterResponse implements core.ContentFilter.
func (f *ContentFilter) FilterResponse(ctx context.Context, conn screen.Connection, op screen.Op, fm screen.FieldMap, output []byte) (screen.FilteredOutput, screen.Screening) {
	if f.Under != nil {
		f.Under(core.ScreeningFrom(ctx))
	}
	if f.Func != nil {
		return f.Func(conn, op, fm, output)
	}
	return screen.FilteredOutput{JSON: output}, screen.Screening{Pipeline: "fake", Fields: []screen.FieldScreening{}, Unscreened: []string{}}
}

// BrokerRouter answers executions with Func, or with 200 and an empty JSON object; it records every request.
type BrokerRouter struct {
	mu       sync.Mutex
	Broker   core.BrokerID
	Func     func(req core.ExecRequest) (core.ExecResult, error)
	Requests []core.ExecRequest
	held     int
	// Consumers is what ConsumerProtocol answers.
	Consumers uint32
}

// Held returns how many answers belong to requests that have not been answered yet, as the hub counts their memory: each
// with its copies (core.AnswerCopies).
func (b *BrokerRouter) Held() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held
}

// Pick implements core.BrokerRouter.
func (b *BrokerRouter) Pick(context.Context, core.WorkspaceID, core.ConnectionID) (core.BrokerID, error) {
	if b.Broker == "" {
		return "", kelso.New(problem.BrokerUnavailable, "")
	}
	return b.Broker, nil
}

// Execute implements core.BrokerRouter.
func (b *BrokerRouter) Execute(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	b.mu.Lock()
	b.Requests = append(b.Requests, req)
	fn := b.Func
	copies := int(core.AnswerCopies(ctx))
	b.held += copies
	b.mu.Unlock()
	defer core.UntilAnswered(ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.held -= copies
	})
	if fn != nil {
		return fn(req)
	}
	return core.ExecResult{
		Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, BodySize: 2}},
		Body: []byte("{}"),
	}, nil
}

// ConsumerProtocol implements core.BrokerRouter.
func (b *BrokerRouter) ConsumerProtocol(core.WorkspaceID, core.BrokerID) uint32 { return b.Consumers }

// Propose implements core.BrokerRouter: every proposal is applied.
func (b *BrokerRouter) Propose(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error) {
	return core.ChangeOutcome{ChangeOutcome: &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Status: "applied", Kind: p.GetKind(),
		Id: p.GetConnectionId(), Object: p.GetObject()}}, nil
}

// Catalog serves a fixed list of ops; every op is visible to every principal of the workspace.
type Catalog struct {
	Defs []core.OpDef
	Impl map[string]kit.AnyOp // keyed by op id
}

// Ops implements core.Catalog.
func (c *Catalog) Ops(context.Context, core.Principal) ([]core.OpDef, error) {
	return append([]core.OpDef(nil), c.Defs...), nil
}

// Resolve implements core.Catalog.
func (c *Catalog) Resolve(_ context.Context, _ core.Principal, con, opID string, version int) (core.OpDef, kit.AnyOp, error) {
	for _, d := range c.Defs {
		if (string(d.Connection.ID) == con || d.Connection.Label == con) && d.Op.ID == opID && (version == 0 || d.Op.Version == version) {
			return d, c.Impl[opID], nil
		}
	}
	return core.OpDef{}, nil, kelso.New(problem.NotFound, "")
}

// Connection implements core.Catalog.
func (c *Catalog) Connection(_ context.Context, _ core.Principal, con string) (core.ConnectionRef, error) {
	for _, d := range c.Defs {
		if string(d.Connection.ID) == con || d.Connection.Label == con {
			return d.Connection, nil
		}
	}
	return core.ConnectionRef{}, kelso.New(problem.NotFound, "")
}

// OpRuntime builds descriptors from the OpDef and returns Output (default "{}") from Run.
type OpRuntime struct {
	Output json.RawMessage
	Func   func(core.RunRequest) (core.RunResult, error)
}

// Describe implements core.OpRuntime.
func (r *OpRuntime) Describe(_ context.Context, p core.Principal, def core.OpDef, _ kit.AnyOp, input json.RawMessage) (core.Descriptor, string, error) {
	var args map[string]any
	if len(input) > 0 {
		if err := json.Unmarshal(input, &args); err != nil {
			return core.Descriptor{}, "", kelso.New(problem.InvalidInput, "body")
		}
	}
	op := def.Op
	return core.Descriptor{Workspace: p.Workspace, Connection: def.Connection, Tier: core.TierOp, Action: core.ActionCall,
		Op: &op, Args: args, Targets: map[string][]string{}, Principal: p,
		Session: core.SessionRef{ID: p.Session, Taint: core.TaintNone}, Now: time.Now()}, def.Title, nil
}

// Run implements core.OpRuntime.
func (r *OpRuntime) Run(_ context.Context, call core.RunRequest) (core.RunResult, error) {
	if r.Func != nil {
		return r.Func(call)
	}
	out := r.Output
	if out == nil {
		out = json.RawMessage("{}")
	}
	return core.RunResult{Output: out, Status: 200}, nil
}

// LockHolder implements core.ApprovalService: an approved (not expired) or executing approval of con holding one
// of keys.
func (s *ApprovalService) LockHolder(_ context.Context, wsp core.WorkspaceID, con core.ConnectionID, keys []string) (core.ApprovalID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, fa := range s.approvals {
		live := fa.a.Status == core.ApprovalExecuting || (fa.a.Status == core.ApprovalApproved && s.now().Before(fa.a.ExpiresAt))
		if live && fa.a.Workspace == wsp && fa.a.Connection == con && slices.ContainsFunc(keys, func(k string) bool { return slices.Contains(fa.locks, k) }) {
			return fa.a.ID, nil
		}
	}
	return "", nil
}
