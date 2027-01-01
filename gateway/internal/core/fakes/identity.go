package fakes

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

// Fakes of the identity ports (core/ports_identity.go). In memory, safe for concurrent use, test code only. The rules
// other packages rely on are kept: a challenge is spent once, before it expires, for its purpose and bound value only;
// a passkey is returned only to a workspace its provenance reaches; a personal connection resolves to its owner.

var (
	_ core.UpstreamIdentity   = (*Upstream)(nil)
	_ core.Confirmer          = (*Confirmer)(nil)
	_ core.RegistrationGate   = RegistrationGate{}
	_ core.PasskeyDirectory   = (*PasskeyDirectory)(nil)
	_ core.Membership         = (*Membership)(nil)
	_ core.ActivationGate     = ActivationGate{}
	_ core.ApproverResolver   = (*ApproverResolver)(nil)
	_ core.ApprovalReassigner = (*Reassigner)(nil)
)

func randID(prefix string) string {
	var b [10]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// ---------------------------------------------------------------------------------------------------------------

// Upstream is a scripted relying party: Begin records the state, Complete returns the claims set for the subject the
// test "signed in" with SignIn, once per state.
type Upstream struct {
	Clock core.Clock
	// Rechecks maps a user to the answer Recheck gives (zero value: still fine).
	Rechecks map[core.UserID]core.RecheckResult

	mu     sync.Mutex
	states map[string]upstreamState
	next   *core.UpstreamClaims
}

type upstreamState struct {
	b      core.UpstreamBegin
	binder string
	exp    time.Time
}

// SignIn sets the claims the next Complete returns.
func (u *Upstream) SignIn(c core.UpstreamClaims) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.next = &c
}

// Begin implements core.UpstreamIdentity.
func (u *Upstream) Begin(_ context.Context, b core.UpstreamBegin) (core.UpstreamRedirect, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.states == nil {
		u.states = map[string]upstreamState{}
	}
	r := core.UpstreamRedirect{ExpiresAt: now(u.Clock).Add(10 * time.Minute)}
	binder := b.Binder
	if binder == "" {
		binder = randID("")
		r.SetBinder = binder
	}
	st := randID("")
	u.states[st] = upstreamState{b: b, binder: binder, exp: r.ExpiresAt}
	r.URL = "https://idp.test/authorize?response_mode=query&state=" + st
	return r, nil
}

// Complete implements core.UpstreamIdentity.
func (u *Upstream) Complete(_ context.Context, q map[string]string, binder string) (core.UpstreamClaims, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	s, ok := u.states[q["state"]]
	delete(u.states, q["state"])
	switch {
	case !ok || s.binder != binder || now(u.Clock).After(s.exp):
		return core.UpstreamClaims{}, kelso.New(problem.UpstreamAuthFailed, "")
	case u.next == nil:
		return core.UpstreamClaims{}, kelso.New(problem.UpstreamAuthFailed, "")
	}
	c := *u.next
	u.next = nil
	c.Purpose, c.Challenge = s.b.Purpose, s.b.Challenge
	return c, nil
}

// Recheck implements core.UpstreamIdentity.
func (u *Upstream) Recheck(_ context.Context, _ core.WorkspaceID, user core.UserID) (core.RecheckResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	r := u.Rechecks[user]
	if r.Unavailable {
		return r, kelso.New(problem.UpstreamUnavailable, "")
	}
	return r, nil
}

// ---------------------------------------------------------------------------------------------------------------

// Confirmer keeps challenges in memory. Methods maps a workspace to its method (passkey when absent); Floor lists
// references that need both kinds. Confirm marks a challenge confirmed with evidence, as the passkey route or the
// upstream callback would.
type Confirmer struct {
	Clock   core.Clock
	TTL     time.Duration // when Create gets no expiry; default 5 minutes
	Methods map[core.WorkspaceID]core.ConfirmMethod
	Floor   map[string]bool
	// Ineligible maps a user to the reason Eligible gives.
	Ineligible map[core.UserID]core.PendingReason

	mu   sync.Mutex
	chal map[core.ConfirmChallengeID]*fakeChallenge
}

type fakeChallenge struct {
	c    core.ConfirmChallenge
	wsp  core.WorkspaceID
	ev   []core.ConfirmEvidence
	used bool
}

// Create implements core.Confirmer.
func (f *Confirmer) Create(ctx context.Context, p core.Principal, purpose core.ConfirmPurpose, ref string, bound []byte, expires time.Time) (core.ConfirmChallenge, error) {
	m, _ := f.Method(ctx, p.Workspace)
	if expires.IsZero() {
		ttl := f.TTL
		if ttl == 0 {
			ttl = 5 * time.Minute
		}
		expires = now(f.Clock).Add(ttl)
	}
	c := core.ConfirmChallenge{ID: core.ConfirmChallengeID(randID(string(ids.PrefixConfirmChallenge))), Purpose: purpose,
		Reference: ref, Method: m, Bound: slices.Clone(bound), ExpiresAt: expires}
	if m == core.ConfirmPasskey {
		c.Options = &core.WebAuthnOptions{ChallengeID: string(c.ID)}
	} else {
		c.Begin = &core.UpstreamBegin{Workspace: p.Workspace, Purpose: core.UpstreamConfirm, Challenge: c.ID}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.chal == nil {
		f.chal = map[core.ConfirmChallengeID]*fakeChallenge{}
	}
	f.chal[c.ID] = &fakeChallenge{c: c, wsp: p.Workspace}
	return c, nil
}

// Confirm attaches evidence to a challenge (the test plays the browser).
func (f *Confirmer) Confirm(id core.ConfirmChallengeID, ev core.ConfirmEvidence) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.chal[id]; c != nil {
		c.ev = append(c.ev, ev)
	}
}

// Prepare implements core.Confirmer.
func (f *Confirmer) Prepare(ctx context.Context, _ core.Principal, _ core.ConfirmChallengeID, _ core.ConfirmPurpose) context.Context {
	return ctx
}

// Spend implements core.Confirmer.
func (f *Confirmer) Spend(_ context.Context, _ *store.Queries, p core.Principal, id core.ConfirmChallengeID, purpose core.ConfirmPurpose, bound []byte) ([]core.ConfirmEvidence, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.chal[id]
	switch {
	case c == nil || c.wsp != p.Workspace || c.c.Purpose != purpose || !bytes.Equal(c.c.Bound, bound):
		return nil, kelso.New(problem.StepUpRequired, "")
	case c.used || !now(f.Clock).Before(c.c.ExpiresAt):
		return nil, kelso.New(problem.ConfirmationStale, "")
	case len(c.ev) == 0:
		return nil, kelso.New(problem.StepUpRequired, "")
	}
	if m := f.methodLocked(p.Workspace); m != c.c.Method {
		return nil, kelso.New(problem.ConfirmationMethodMismatch, "")
	}
	need := f.requiredLocked(p.Workspace, c.c.Reference)
	for _, k := range need {
		if !slices.ContainsFunc(c.ev, func(e core.ConfirmEvidence) bool { return e.Kind == k }) {
			return nil, kelso.New(problem.FloorPasskeyRequired, "")
		}
	}
	c.used = true
	return slices.Clone(c.ev), nil
}

func (f *Confirmer) methodLocked(wsp core.WorkspaceID) core.ConfirmMethod {
	if m, ok := f.Methods[wsp]; ok {
		return m
	}
	return core.ConfirmPasskey
}

func (f *Confirmer) requiredLocked(wsp core.WorkspaceID, ref string) []evidence.Kind {
	if f.Floor[ref] {
		return []evidence.Kind{evidence.KindUpstream, evidence.KindWebAuthn}
	}
	if f.methodLocked(wsp) == core.ConfirmUpstream {
		return []evidence.Kind{evidence.KindUpstream}
	}
	return []evidence.Kind{evidence.KindWebAuthn}
}

// Method implements core.Confirmer.
func (f *Confirmer) Method(_ context.Context, wsp core.WorkspaceID) (core.ConfirmMethod, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.methodLocked(wsp), nil
}

// MethodFor implements core.Confirmer: the fake's workspace method is everyone's (per_person counts as passkey).
func (f *Confirmer) MethodFor(ctx context.Context, wsp core.WorkspaceID, _ core.UserID) (core.ConfirmMethod, error) {
	m, err := f.Method(ctx, wsp)
	if m == core.ConfirmPerPerson {
		m = core.ConfirmPasskey
	}
	return m, err
}

// Accepts implements core.Confirmer: the person's method only.
func (f *Confirmer) Accepts(ctx context.Context, wsp core.WorkspaceID, user core.UserID, m core.ConfirmMethod) error {
	if mine, _ := f.MethodFor(ctx, wsp, user); mine != m {
		return kelso.New(problem.ConfirmationMethodMismatch, "")
	}
	return nil
}

// Required implements core.Confirmer.
func (f *Confirmer) Required(_ context.Context, p core.Principal, _ core.ConfirmPurpose, ref string) ([]evidence.Kind, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requiredLocked(p.Workspace, ref), nil
}

// Eligible implements core.Confirmer.
func (f *Confirmer) Eligible(_ context.Context, _ core.WorkspaceID, user core.UserID, _ core.ConfirmPurpose, _ string) (bool, core.PendingReason, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.Ineligible[user]; ok {
		return false, r, nil
	}
	return true, "", nil
}

// RegistrationGate allows every registration; Hold, when set, is returned as the held approval, and Refuse, when set,
// refuses the registration as it finishes.
type RegistrationGate struct {
	Hold   *core.Approval
	Refuse error
}

// Allow implements core.RegistrationGate.
func (g RegistrationGate) Allow(context.Context, core.Principal) (*core.Approval, error) {
	return g.Hold, nil
}

// Consume implements core.RegistrationGate.
func (g RegistrationGate) Consume(context.Context, core.Principal, core.ConfirmChallengeID) error {
	return g.Refuse
}

// ---------------------------------------------------------------------------------------------------------------

// PasskeyDirectory holds passkey records and active memberships (account → workspace → user).
type PasskeyDirectory struct {
	mu      sync.Mutex
	records []core.PasskeyRecord
	members map[core.AccountID]map[core.WorkspaceID]core.UserID
}

// Add stores a record.
func (d *PasskeyDirectory) Add(r core.PasskeyRecord) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.records = append(d.records, r)
}

// Join records an active membership of acc in wsp as user.
func (d *PasskeyDirectory) Join(acc core.AccountID, wsp core.WorkspaceID, user core.UserID) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.members == nil {
		d.members = map[core.AccountID]map[core.WorkspaceID]core.UserID{}
	}
	if d.members[acc] == nil {
		d.members[acc] = map[core.WorkspaceID]core.UserID{}
	}
	d.members[acc][wsp] = user
}

// Leave ends a membership.
func (d *PasskeyDirectory) Leave(acc core.AccountID, wsp core.WorkspaceID) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.members[acc], wsp)
}

// reach returns the record as seen from wsp, or false.
func (d *PasskeyDirectory) reach(r core.PasskeyRecord, wsp core.WorkspaceID) (core.PasskeyRecord, bool) {
	if r.Removed {
		return r, false
	}
	if r.Provenance == core.ProvenanceIdP && r.IdPWorkspace != wsp {
		return r, false
	}
	u, ok := d.members[r.Account][wsp]
	if !ok {
		return r, false
	}
	r.User = u
	return r, true
}

// Credential implements core.PasskeyDirectory.
func (d *PasskeyDirectory) Credential(_ context.Context, wsp core.WorkspaceID, cred []byte) (core.PasskeyRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.records {
		if bytes.Equal(r.CredentialID, cred) {
			if r, ok := d.reach(r, wsp); ok {
				return r, nil
			}
		}
	}
	return core.PasskeyRecord{}, notFound()
}

// ForUser implements core.PasskeyDirectory.
func (d *PasskeyDirectory) ForUser(_ context.Context, wsp core.WorkspaceID, user core.UserID) ([]core.PasskeyRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []core.PasskeyRecord
	for _, r := range d.records {
		if r, ok := d.reach(r, wsp); ok && r.User == user {
			out = append(out, r)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------------------

// Membership: Members maps a connection to its members (absent: visible to everyone); Owners maps a personal connection
// to its owner (a personal connection is visible to its owner only).
type Membership struct {
	Members map[core.ConnectionID][]core.UserID
	Owners  map[core.ConnectionID]core.UserID
}

// Visible implements core.Membership.
func (m *Membership) Visible(_ context.Context, p core.Principal, con core.ConnectionID) (bool, error) {
	u := core.UserID(p.Root())
	if o, ok := m.Owners[con]; ok {
		return o == u, nil
	}
	ms, ok := m.Members[con]
	return !ok || slices.Contains(ms, u), nil
}

// Personal implements core.Membership.
func (m *Membership) Personal(_ context.Context, _ core.WorkspaceID, con core.ConnectionID) (core.UserID, bool, error) {
	o, ok := m.Owners[con]
	return o, ok, nil
}

// ActivationGate holds every widening activation as Held when Held is set; otherwise it goes ahead.
type ActivationGate struct{ Held *core.Approval }

// Check implements core.ActivationGate.
func (g ActivationGate) Check(_ context.Context, _ *store.Queries, _ core.Principal, _ core.WorkspaceID, c core.PolicyChangeClass) (bool, error) {
	return g.Held != nil && (c.Widening || len(c.PersonalWidening) > 0), nil
}

// Hold implements core.ActivationGate.
func (g ActivationGate) Hold(context.Context, core.Principal, core.WorkspaceID, core.PolicyChangeClass) (core.Approval, error) {
	return *g.Held, nil
}

// ApproverResolver resolves a spec to its users and the members of its roles; a personal connection to its owner.
type ApproverResolver struct {
	Membership *Membership
	RoleUsers  map[string][]core.UserID
}

// Resolve implements core.ApproverResolver.
func (r *ApproverResolver) Resolve(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, spec core.ApproverSpec) ([]core.UserID, error) {
	if r.Membership != nil {
		if o, ok, _ := r.Membership.Personal(ctx, wsp, con); ok {
			return []core.UserID{o}, nil
		}
	}
	out := slices.Clone(spec.Users)
	for _, role := range spec.Roles {
		out = append(out, r.RoleUsers[role]...)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Reassigner records the users whose approvals were reassigned.
type Reassigner struct {
	mu    sync.Mutex
	Users []core.UserID
}

// WithdrawAll implements core.ApprovalReassigner.
func (r *Reassigner) WithdrawAll(context.Context, core.WorkspaceID, []string, string, string) error {
	return nil
}

// ReassignFor implements core.ApprovalReassigner.
func (r *Reassigner) ReassignFor(_ context.Context, _ core.WorkspaceID, user core.UserID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Users = append(r.Users, user)
	return nil
}
