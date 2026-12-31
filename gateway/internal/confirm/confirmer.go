// Package confirm is the workspace's Confirmer (ADR-0027, 05 Confirmations): every
// confirmation challenge, passkey or upstream, in confirm_challenges, created and spent in a method the workspace's
// setting takes for the person.
//
// The passkey and upstream settings are exclusive: in passkey mode an upstream confirmation is refused, in upstream
// mode a passkey assertion is (confirmation_method_mismatch), and nothing falls back. Under per_person (the default,
// person.go) each person confirms at the provider when their latest accepted token there proves it, otherwise with
// their passkey, and a passkey is accepted from anyone who has one. A passkey approval keeps the challenge and checks
// of the approval service's passkey Confirmer. An upstream challenge binds the same value a passkey would have signed;
// the round trip's nonce is derived from it (evidence.UpstreamNonce), and the callback (upstream.go) checks the
// provider's answer against the challenge, then spends it and does the confirmed thing in one transaction.
package confirm

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/pkg/evidence"
)

// ChallengeTTL bounds an upstream challenge (ADR-0027 §2.1: at most 5 minutes, and never after what it confirms):
// the relying party's round-trip lifetime, which also bounds a leaked authorization URL.
const ChallengeTTL = upstream.RequestTTL

// Approvals is what the Confirmer needs of the approval service: its passkey challenges, and recording an approve
// confirmed upstream in the callback's transaction.
type Approvals interface {
	PasskeyConfirmer() core.Confirmer
	PasskeyVerifier() core.EvidenceVerifier
	EvidenceKey(ctx context.Context, wsp core.WorkspaceID, cred []byte) (core.PasskeyKey, error)
	DecideUpstream(ctx context.Context, q *store.Queries, p core.Principal, d approvals.UpstreamDecision) ([]core.ApprovalID, error)
	Decided(ctx context.Context, wsp core.WorkspaceID, list []core.ApprovalID)
	Get(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.Approval, error)
}

// Passkeys is what the Confirmer needs of the passkey service: the step-up binding, options and assertions over a
// challenge (a link confirmed by passkey), and the principal of the web session that started a confirmation.
type Passkeys interface {
	StepUpBind(ctx context.Context, p core.Principal, req core.StepUpRequest, requestHash [32]byte) (authn.StepUpBinding, error)
	StepUpOptions(ctx context.Context, p core.Principal, req core.StepUpRequest, requestHash [32]byte) (core.WebAuthnOptions, error)
	ConfirmOptions(ctx context.Context, p core.Principal, challenge []byte, exp time.Time) (json.RawMessage, error)
	VerifyConfirmAssertion(ctx context.Context, p core.Principal, challenge []byte, credential json.RawMessage, c core.ClientInfo) error
	SessionPrincipal(ctx context.Context, user core.UserID, session string) (core.Principal, error)
}

// Config wires a Service.
type Config struct {
	Workspace core.WorkspaceID
	Store     *store.Store
	// Upstream is the workspace's relying party: the provider's settings (skew, acr_any, amr_any) and its links.
	Upstream *upstream.Service
	Audit    core.AuditLog
	Clock    core.Clock   // default: the system clock
	Log      *slog.Logger // default: discard
	// Directory answers whether a user has a passkey (the floor passkey, a switch to passkey). Rule holds a settings
	// change or a first passkey for a second owner or admin (*twoperson.Service). Floor says which step-up requests are
	// floor actions (FloorRoutes); nil counts every step-up as one while floor_passkey is on.
	Directory core.PasskeyDirectory
	Rule      RuleHolder
	Floor     FloorClassifier
}

// Service implements core.Confirmer for both methods. Wire must be called before it confirms anything: the approval
// and passkey services are built after it (they take it as their Confirmer).
type Service struct {
	cfg Config

	mu        sync.RWMutex
	approvals Approvals
	passkeys  Passkeys
	execute   func(ctx context.Context, ids []core.ApprovalID)
}

var (
	_ core.Confirmer        = (*Service)(nil)
	_ core.EvidenceVerifier = (*Service)(nil)
)

// New checks cfg and returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Workspace == "" || cfg.Store == nil || cfg.Audit == nil {
		return nil, errors.New("confirm: Workspace, Store and Audit are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Service{cfg: cfg}, nil
}

// Wire gives the Service the approval and passkey services.
func (s *Service) Wire(a Approvals, p Passkeys) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approvals, s.passkeys = a, p
}

// WireExecutor gives the Service what starts approved calls (the API server's, built after it): an approval decided
// at the upstream callback or at a floor action's passkey half runs as one decided through the API does. nil (the
// default) starts nothing.
func (s *Service) WireExecutor(run func(ctx context.Context, ids []core.ApprovalID)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.execute = run
}

// decided tells the approval service about approvals decided here, then starts those now approved.
func (s *Service) decided(ctx context.Context, apr Approvals, ids []core.ApprovalID) {
	if len(ids) == 0 {
		return
	}
	apr.Decided(ctx, s.cfg.Workspace, ids)
	s.mu.RLock()
	run := s.execute
	s.mu.RUnlock()
	if run != nil {
		run(ctx, ids)
	}
}

func (s *Service) deps() (Approvals, Passkeys, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.approvals == nil || s.passkeys == nil {
		return nil, nil, kelso.New(problem.Internal, "confirmations are not wired")
	}
	return s.approvals, s.passkeys, nil
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

func (s *Service) wsp() string { return string(s.cfg.Workspace) }

func (s *Service) tx(ctx context.Context, fn func(q *store.Queries) error) error {
	return s.cfg.Store.WithWorkspace(ctx, s.cfg.Workspace, fn)
}

func internal(what string, err error) error {
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return err
	}
	return kelso.Wrap(problem.Internal, fmt.Errorf("confirm: %s: %w", what, err), "")
}

// Settings are the workspace's confirmation settings (workspaces.settings->'confirmations'). Absent means per_person
// with everything off.
type Settings struct {
	Method            core.ConfirmMethod `json:"method"`
	FloorPasskey      bool               `json:"floor_passkey"`
	AllowPasswordOnly bool               `json:"allow_password_only"`
	PasswordOnlyAck   string             `json:"password_only_ack,omitempty"`
	// MethodChangedAt is when the method last changed (absent while it never did): every user sees a notice for 7 days
	// after a switch (ADR-0027 §4). Written by the change itself, never taken from a request.
	MethodChangedAt *time.Time `json:"method_changed_at,omitempty"`
}

// Settings reads the workspace's confirmation settings. An unknown method fails closed (internal), so nothing
// reads a damaged setting as passkey.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	var st Settings
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		st, err = s.settingsIn(ctx, q)
		return err
	})
	return st, err
}

// settingsIn reads the confirmation settings in q's transaction.
func (s *Service) settingsIn(ctx context.Context, q *store.Queries) (Settings, error) {
	raw, err := q.ConfirmSettings(ctx, s.wsp())
	if err != nil {
		return Settings{}, internal("read settings", err)
	}
	var st Settings
	if err := json.Unmarshal(raw, &st); err != nil {
		return Settings{}, internal("decode settings", err)
	}
	switch st.Method {
	case "":
		st.Method = core.ConfirmPerPerson
	case core.ConfirmPasskey, core.ConfirmUpstream, core.ConfirmPerPerson:
	default:
		return Settings{}, internal("settings", fmt.Errorf("unknown method %q", st.Method))
	}
	return st, nil
}

// Method implements core.Confirmer.
func (s *Service) Method(ctx context.Context, wsp core.WorkspaceID) (core.ConfirmMethod, error) {
	if wsp != s.cfg.Workspace {
		return "", kelso.New(problem.WorkspaceMismatch, "")
	}
	st, err := s.Settings(ctx)
	return st.Method, err
}

// Required implements core.Confirmer: one evidence of the method p confirms in (chosen), and both kinds for an
// approval of a floor action confirmed at the provider under floor_passkey (reference names the approvals).
func (s *Service) Required(ctx context.Context, p core.Principal, purpose core.ConfirmPurpose, reference string) ([]evidence.Kind, error) {
	if p.Workspace != s.cfg.Workspace {
		return nil, kelso.New(problem.WorkspaceMismatch, "")
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	m, err := s.chosen(ctx, st, core.UserID(p.Root()))
	if err != nil {
		return nil, err
	}
	if m != core.ConfirmUpstream {
		return []evidence.Kind{evidence.KindWebAuthn}, nil
	}
	floor := false
	if floorOn(st) && purpose == core.ConfirmApproval && reference != "" {
		if err := s.tx(ctx, func(q *store.Queries) error {
			floor, err = s.floorApprovals(ctx, q, reference)
			return err
		}); err != nil {
			return nil, err
		}
	}
	if floor {
		return []evidence.Kind{evidence.KindUpstream, evidence.KindWebAuthn}, nil
	}
	return []evidence.Kind{evidence.KindUpstream}, nil
}

// Eligible implements core.Confirmer: whoever may decide may confirm, except that under floor_passkey an approval of
// a floor action confirmed at the provider needs a passkey as well (floor_passkey_required for a user without one),
// and that under per_person a person without a passkey whose provider can't take confirmations needs one
// (passkey_required).
func (s *Service) Eligible(ctx context.Context, wsp core.WorkspaceID, user core.UserID, purpose core.ConfirmPurpose, reference string) (bool, core.PendingReason, error) {
	if wsp != s.cfg.Workspace {
		return false, "", kelso.New(problem.WorkspaceMismatch, "")
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return false, "", err
	}
	switch st.Method {
	case core.ConfirmPasskey:
		return true, "", nil
	case core.ConfirmPerPerson:
		has, err := s.hasPasskey(ctx, user)
		if err != nil || has {
			return err == nil, "", err
		}
		ok, err := s.canProve(ctx, st, user)
		if err != nil {
			return false, "", err
		}
		if !ok {
			return false, core.PendingPasskeyRequired, nil
		}
	}
	p := core.Principal{Workspace: wsp, ID: core.PrincipalID(user), Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}}
	need, err := s.Required(core.WithConfirmMethod(ctx, core.ConfirmUpstream), p, purpose, reference)
	if err != nil || len(need) < 2 {
		return err == nil, "", err
	}
	has, err := s.hasPasskey(ctx, user)
	if err != nil {
		return false, "", err
	}
	if !has {
		return false, core.PendingFloorPasskeyRequired, nil
	}
	return true, "", nil
}

// binderOf is what a challenge records as its session: the web session, or the CLI's token family (05 Step-up).
func binderOf(p core.Principal) string {
	if p.WebSession != "" {
		return p.WebSession
	}
	return string(p.Family)
}

// Create implements core.Confirmer. In passkey mode an approval challenge is the approval service's passkey Confirmer's
// and a link challenge is a passkey challenge over its bound value; a step-up is made by CreateStepUp. In upstream mode
// it is a challenge for the upstream round trip, valid for at most ChallengeTTL and never after expires. A link in
// upstream mode is made by enrol code or invite, not by a session alone.
func (s *Service) Create(ctx context.Context, p core.Principal, purpose core.ConfirmPurpose, reference string, bound []byte, expires time.Time) (core.ConfirmChallenge, error) {
	if p.Workspace != s.cfg.Workspace {
		return core.ConfirmChallenge{}, kelso.New(problem.WorkspaceMismatch, "")
	}
	if len(bound) != 32 || len(reference) > 2048 {
		return core.ConfirmChallenge{}, kelso.New(problem.InvalidInput, "bound value")
	}
	apr, pks, err := s.deps()
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	m, err := s.chosen(ctx, st, core.UserID(p.Root()))
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	switch {
	case m == core.ConfirmPasskey && purpose == core.ConfirmApproval:
		return apr.PasskeyConfirmer().Create(ctx, p, purpose, reference, bound, expires)
	case m == core.ConfirmPasskey && purpose == core.ConfirmLink:
		ch, err := s.insert(ctx, p, purpose, reference, core.ConfirmPasskey, bound, nil, nil, expires, false)
		if err != nil {
			return core.ConfirmChallenge{}, err
		}
		pk, err := pks.ConfirmOptions(ctx, p, bound, ch.ExpiresAt)
		if err != nil {
			return core.ConfirmChallenge{}, err
		}
		ch.Options = &core.WebAuthnOptions{ChallengeID: string(ch.ID), PublicKey: pk}
		return ch, nil
	case m == core.ConfirmUpstream && purpose == core.ConfirmApproval:
		need, err := s.Required(core.WithConfirmMethod(ctx, m), p, purpose, reference)
		if err != nil {
			return core.ConfirmChallenge{}, err
		}
		floor := len(need) == 2
		if floor {
			if err := s.requirePasskey(ctx, core.UserID(p.Root())); err != nil {
				return core.ConfirmChallenge{}, err
			}
		}
		return s.insert(ctx, p, purpose, reference, core.ConfirmUpstream, bound, nil, nil, expires, floor)
	case m == core.ConfirmUpstream && purpose == core.ConfirmLink:
		return core.ConfirmChallenge{}, kelso.New(problem.ConfirmationMethodMismatch,
			"in upstream mode a new link is made with an enrol code or an invite")
	case purpose == core.ConfirmStepUp:
		return core.ConfirmChallenge{}, kelso.New(problem.InvalidInput, "a step-up is created with its request")
	}
	return core.ConfirmChallenge{}, kelso.New(problem.ConfirmationMethodMismatch, string(purpose)+" isn't confirmed in "+string(m)+" mode")
}

// CreateStepUp makes the confirmation of a step-up request (POST /v1/confirm with purpose step_up) in the method the
// caller confirms in (chosen): authn's step-up options for a passkey; for the provider a challenge over the request
// hash, with the canonical request and the summary the confirming page shows, bound to the caller's session or CLI
// family.
func (s *Service) CreateStepUp(ctx context.Context, p core.Principal, req core.StepUpRequest, requestHash [32]byte) (core.ConfirmChallenge, error) {
	_, pks, err := s.deps()
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	if p.Workspace != s.cfg.Workspace {
		return core.ConfirmChallenge{}, kelso.New(problem.WorkspaceMismatch, "")
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	m, err := s.chosen(ctx, st, core.UserID(p.Root()))
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	if m == core.ConfirmPasskey {
		o, err := pks.StepUpOptions(ctx, p, req, requestHash)
		if err != nil {
			return core.ConfirmChallenge{}, err
		}
		return core.ConfirmChallenge{ID: core.ConfirmChallengeID(o.ChallengeID), Purpose: core.ConfirmStepUp,
			Method: core.ConfirmPasskey, Bound: requestHash[:], Options: &o, ExpiresAt: s.now().Add(core.StepUpLifetime(p, req))}, nil
	}
	b, err := pks.StepUpBind(ctx, p, req, requestHash)
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	floor, err := s.floorStepUp(ctx, p, st, req)
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	if floor {
		if err := s.requirePasskey(ctx, core.UserID(p.Root())); err != nil {
			return core.ConfirmChallenge{}, err
		}
	}
	ch, err := s.insert(ctx, p, core.ConfirmStepUp, "", core.ConfirmUpstream, requestHash[:], b.Canonical, &b.Summary,
		s.now().Add(core.StepUpLifetime(p, req)), floor)
	if err != nil {
		return ch, err
	}
	if !floor {
		if len(b.Details) > 0 {
			// What the request loosens, for the page to show before the sign-in at the provider; no passkey is asked,
			// so the options carry no public key.
			ch.Options = &core.WebAuthnOptions{ChallengeID: string(ch.ID), PublicKey: json.RawMessage(`{}`), Details: b.Details}
		}
		return ch, nil
	}
	// The passkey half's options, over a value of this challenge's own (core.FloorStepUpValue), for the page to ask once
	// the provider confirmed.
	pk, err := pks.ConfirmOptions(ctx, p, core.FloorStepUpValue(string(ch.ID), requestHash[:]), ch.ExpiresAt)
	if err != nil {
		return core.ConfirmChallenge{}, err
	}
	ch.Options = &core.WebAuthnOptions{ChallengeID: string(ch.ID), PublicKey: pk, Details: b.Details}
	return ch, nil
}

// insert stores a challenge of p in method.
func (s *Service) insert(ctx context.Context, p core.Principal, purpose core.ConfirmPurpose, reference string, method core.ConfirmMethod,
	bound, request []byte, summary *string, expires time.Time, floor bool) (core.ConfirmChallenge, error) {
	now := s.now()
	exp := expires
	if method == core.ConfirmUpstream && (exp.IsZero() || exp.After(now.Add(ChallengeTTL))) {
		exp = now.Add(ChallengeTTL)
	}
	if exp.IsZero() {
		exp = now.Add(ChallengeTTL)
	}
	if !exp.After(now) {
		return core.ConfirmChallenge{}, kelso.New(problem.InvalidInput, "what is confirmed has expired")
	}
	user, leaf, bind := string(p.Root()), string(p.ID), binderOf(p)
	if p.Root().Kind() != ids.KindUser || bind == "" {
		return core.ConfirmChallenge{}, kelso.New(problem.InsufficientScope, "a confirmation is made by a person, from their own session or CLI")
	}
	out := core.ConfirmChallenge{ID: core.ConfirmChallengeID(ids.New(ids.PrefixConfirmChallenge)), Purpose: purpose,
		Reference: reference, Method: method, Bound: bound, ExpiresAt: exp, Floor: floor}
	var challenge []byte
	if method == core.ConfirmPasskey {
		challenge = bound
	}
	err := s.tx(ctx, func(q *store.Queries) error {
		_, err := q.ConfirmCreate(ctx, store.ConfirmCreateParams{WorkspaceID: s.wsp(), ID: string(out.ID),
			Purpose: string(purpose), Reference: reference, Method: string(method), Challenge: challenge, UserID: &user,
			SessionID: &bind, PrincipalID: &leaf, BoundHash: bound, BoundRequest: request, Summary: summary,
			ExpiresAt: exp, Now: now})
		if err != nil {
			return internal("insert challenge", err)
		}
		if floor {
			if _, err := q.ConfirmSetFloor(ctx, s.wsp(), string(out.ID)); err != nil {
				return internal("floor challenge", err)
			}
		}
		_, err = q.ConfirmSweepTokens(ctx, s.wsp(), now.Add(-evidence.UpstreamMaxSkew))
		return err
	})
	if err != nil {
		return core.ConfirmChallenge{}, internal("create", err)
	}
	if method == core.ConfirmUpstream {
		out.Begin = &core.UpstreamBegin{Workspace: s.cfg.Workspace, Purpose: core.UpstreamConfirm, Challenge: out.ID}
	}
	return out, nil
}

// Spend implements core.Confirmer, in q's transaction. A passkey approval is spent by the approval service's passkey
// Confirmer. A link or an upstream step-up must have been confirmed (a passkey over the link, the upstream callback for
// the step-up) and is spent once by the request it confirms: the same user, leaf principal and binder, the same bound
// value, unexpired and in the current method. An upstream approval is spent by its callback, never here.
func (s *Service) Spend(ctx context.Context, q *store.Queries, p core.Principal, id core.ConfirmChallengeID, purpose core.ConfirmPurpose, bound []byte) ([]core.ConfirmEvidence, error) {
	notFound := kelso.New(problem.NotFound, "challenge")
	if p.Workspace != s.cfg.Workspace || ids.Check(ids.PrefixConfirmChallenge, string(id)) != nil {
		return nil, notFound
	}
	apr, _, err := s.deps()
	if err != nil {
		return nil, err
	}
	st, err := s.settingsIn(ctx, q)
	if err != nil {
		return nil, err
	}
	// The method is the challenge's own, which the settings must still take from this person.
	got, err := q.ConfirmGet(ctx, s.wsp(), string(id))
	if store.IsNotFound(err) {
		return nil, notFound
	}
	if err != nil {
		return nil, internal("get challenge", err)
	}
	m := core.ConfirmMethod(got.Method)
	if err := s.accepts(store.Join(ctx, q), st, core.UserID(p.Root()), m); err != nil {
		return nil, err
	}
	switch {
	case purpose == core.ConfirmApproval && m == core.ConfirmPasskey:
		return apr.PasskeyConfirmer().Spend(ctx, q, p, id, purpose, bound)
	case purpose == core.ConfirmApproval:
		return nil, kelso.New(problem.ConfirmationMethodMismatch, "an upstream approval is confirmed at its callback")
	case purpose == core.ConfirmStepUp && m == core.ConfirmPasskey:
		return nil, kelso.New(problem.ConfirmationMethodMismatch, "")
	case purpose != core.ConfirmStepUp && purpose != core.ConfirmLink:
		return nil, notFound
	}
	ch, err := q.ConfirmSpendConfirmed(ctx, store.ConfirmSpendConfirmedParams{Now: s.now(), WorkspaceID: s.wsp(),
		ID: string(id), Purpose: string(purpose), Method: string(m)})
	if store.IsNotFound(err) {
		return nil, s.unspent(ctx, q, p, id, purpose, notFound)
	}
	if err != nil {
		return nil, internal("spend challenge", err)
	}
	if !owns(ch, p) || subtle.ConstantTimeCompare(ch.BoundHash, bound) != 1 {
		return nil, kelso.New(problem.StepUpRequired, "the confirmation is for another request")
	}
	if m == core.ConfirmUpstream && purpose == core.ConfirmStepUp && !ch.Floor {
		// A step-up made before the request counted as a floor action (the setting, or what it changes, moved since):
		// the request is judged again from the one the challenge stored, and a floor action needs the passkey half.
		if err := s.floorSince(ctx, q, ch); err != nil {
			return nil, err
		}
	}
	kind := evidence.KindWebAuthn
	if m == core.ConfirmUpstream {
		kind = evidence.KindUpstream
	}
	at := ch.CreatedAt
	if ch.ConfirmedAt != nil {
		at = *ch.ConfirmedAt
	}
	ev := core.ConfirmEvidence{Kind: kind, User: core.UserID(p.Root()), At: at}
	if m == core.ConfirmUpstream {
		if ch.UpstreamIss == nil || ch.UpstreamSub == nil {
			return nil, internal("spend challenge", fmt.Errorf("upstream challenge %s confirmed without its subject", ch.ID))
		}
		ev.Issuer, ev.Subject = *ch.UpstreamIss, *ch.UpstreamSub
	}
	out := []core.ConfirmEvidence{ev}
	if ch.Floor {
		// Confirmed only by the passkey half, after the upstream one (ConfirmMarkFloorConfirmed).
		if ch.UpstreamOkAt == nil {
			return nil, internal("spend challenge", fmt.Errorf("floor challenge %s confirmed without its upstream half", ch.ID))
		}
		ev.At = *ch.UpstreamOkAt
		out = []core.ConfirmEvidence{ev, {Kind: evidence.KindWebAuthn, User: core.UserID(p.Root()), At: at}}
	}
	return out, nil
}

// preparedKey carries, to Spend, what Prepare found of a step-up challenge.
type preparedKey struct{}

type prepared struct {
	id    string
	floor bool // its stored request is a floor action now
	err   error
}

// Prepare implements core.Confirmer: an upstream step-up made before its request counted as a floor action (the
// setting, or what it changes, moved since) is judged again from the request the challenge stored. That may ask the
// identity side for the person's passkeys, so it can't wait for the caller's transaction; the settings are read again
// there (floorSince). What it can't find out is refused there too.
func (s *Service) Prepare(ctx context.Context, p core.Principal, id core.ConfirmChallengeID, purpose core.ConfirmPurpose) context.Context {
	if purpose != core.ConfirmStepUp || p.Workspace != s.cfg.Workspace || ids.Check(ids.PrefixConfirmChallenge, string(id)) != nil {
		return ctx
	}
	out := prepared{id: string(id)}
	var ch store.ConfirmChallenge
	err := s.tx(ctx, func(q *store.Queries) (err error) {
		ch, err = q.ConfirmGet(ctx, s.wsp(), string(id))
		return err
	})
	switch {
	case store.IsNotFound(err), err == nil && (ch.Method != string(core.ConfirmUpstream) || ch.Floor || !owns(ch, p)):
		return ctx // nothing to judge, or Spend refuses it
	case err != nil:
		out.err = internal("get challenge", err)
	default:
		var req core.StepUpRequest
		if err := json.Unmarshal(ch.BoundRequest, &req); err != nil {
			out.floor = true
		} else {
			out.floor, out.err = s.floorRequest(ctx, p, req)
		}
	}
	return context.WithValue(ctx, preparedKey{}, out)
}

// floorSince refuses the spend of an upstream step-up without the passkey half when its stored request is a floor
// action under the settings now (floor_passkey_required; the caller's transaction rolls the spend back). A challenge
// Prepare didn't judge counts as one.
func (s *Service) floorSince(ctx context.Context, q *store.Queries, ch store.ConfirmChallenge) error {
	st, err := s.settingsIn(ctx, q)
	if err != nil || !floorOn(st) {
		return err
	}
	pre, ok := ctx.Value(preparedKey{}).(prepared)
	switch {
	case !ok || pre.id != ch.ID:
	case pre.err != nil:
		return pre.err
	case !pre.floor:
		return nil
	}
	return kelso.New(problem.FloorPasskeyRequired, "this change needs a passkey as well; confirm it again")
}

// unspent is why Spend found nothing to spend: step_up_denied for p's own step-up that the user denied in the browser
// (the CLI stops asking, as with a denied passkey hand-off), else notFound.
func (s *Service) unspent(ctx context.Context, q *store.Queries, p core.Principal, id core.ConfirmChallengeID, purpose core.ConfirmPurpose, notFound error) error {
	if purpose != core.ConfirmStepUp {
		return notFound
	}
	ch, err := q.ConfirmGet(ctx, s.wsp(), string(id))
	if store.IsNotFound(err) {
		return notFound
	}
	if err != nil {
		return internal("get challenge", err)
	}
	if ch.Purpose == string(purpose) && ch.DeniedAt != nil && owns(ch, p) {
		return kelso.New(problem.StepUpDenied, "")
	}
	return notFound
}

// owns reports a challenge created by p: the same user, leaf principal and binder.
func owns(ch store.ConfirmChallenge, p core.Principal) bool {
	return eq(ch.UserID, string(p.Root())) && eq(ch.PrincipalID, string(p.ID)) && eq(ch.SessionID, binderOf(p))
}

func eq(p *string, v string) bool { return p != nil && *p == v }

// Verify implements core.EvidenceVerifier for decisions submitted to the approval service (POST /v1/approvals/decide):
// the approval service's WebAuthn check where the settings take the decider's passkey (passkey, per_person); in
// upstream mode a WebAuthn evidence alone is confirmation_method_mismatch, refused before anything is spent (an
// upstream approve is recorded by its callback).
func (s *Service) Verify(ctx context.Context, p core.Principal, st []byte, challenge []byte, set evidence.DecisionEvidence) ([]core.ConfirmEvidence, error) {
	apr, _, err := s.deps()
	if err != nil {
		return nil, err
	}
	if err := s.Accepts(ctx, p.Workspace, core.UserID(p.Root()), core.ConfirmPasskey); err != nil {
		return nil, err
	}
	return apr.PasskeyVerifier().Verify(core.WithConfirmMethod(ctx, core.ConfirmPasskey), p, st, challenge, set)
}
