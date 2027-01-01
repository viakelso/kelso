// Package twoperson is the two-person rule of a team workspace (14 Team mode).
//
// The setting team.two_person (workspaces.settings) is "on" or "off"; unset, it is off: the rule holds only where
// somebody chose it. Once the workspace has two active owners or admins and nobody has chosen, Settings.Undecided says so
// and the admin asks. While it is on:
//
//   - a widening policy activation (a rollback to a wider version too) by one owner or admin is held as an approval
//     of kelso.policy.activate@1 that another owner or admin decides (ActivationGate). The approval binds the
//     version and the active version it replaces; once approved it activates that version, and only if the active
//     version is still the one it replaced (otherwise it fails with conflict, and the requester asks again);
//   - turning the rule off is itself a widening, held as kelso.settings.team@1 (SetTwoPerson). Turning it on goes
//     ahead at once;
//   - changing who else is an owner or admin is held as kelso.team.member@1 (team.Gate): giving another member
//     admin (or offering owner), taking owner or admin from them, disabling or removing them. Without this one owner or
//     admin could demote or remove the other, or make a second account of their own admin, and then widen alone;
//   - so is giving approver or auditor, to oneself or to anybody, and member to oneself: one admin alone can't become, or
//     make a second account of their own, somebody who decides approvals or reads the audit log. A new user, invited or
//     managed, can start as a member only; more is given once they joined.
//
// A sole owner or admin isn't blocked: with fewer than two the rule holds nothing. The requester's own user never
// decides a held change, from any of their clients (approvals.Config.RuleOps). A workspace-wide change that widens a
// member's personal connection is refused with personal_connection, whoever activates and whatever this rule says
// (14 Shared and personal connections).
//
// Both ops run inside the gateway when their approval executes (core.InternalOp, Ops).
package twoperson

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/pkg/grant"
)

// Values of team.two_person.
const (
	On  = "on"
	Off = "off"
)

// MinAdmins is how many active owners or admins the rule needs to hold anything. It is the rule's meaning, not a
// tunable: with one there is nobody else to ask.
const MinAdmins = 2

// Rule is the rule name a held change records (approvals.rules).
const Rule = "two_person"

// Holder holds an approval (*approvals.Service).
type Holder interface {
	Hold(ctx context.Context, h core.HoldRequest) (core.Approval, error)
}

// Activator activates a policy version (core.PolicyStore).
type Activator interface {
	Activate(ctx context.Context, wsp core.WorkspaceID, version int, by core.PrincipalID, ifMatch string, stepUp bool) (core.PolicyVersion, error)
}

// Team makes an approved member change (*team.Service).
type Team interface {
	GrantRole(ctx context.Context, p core.Principal, id core.UserID, role string) (team.RoleChange, error)
	RevokeRole(ctx context.Context, p core.Principal, id core.UserID, role string) (team.RoleChange, error)
	Update(ctx context.Context, p core.Principal, id core.UserID, displayName, status *string) (core.TeamUser, error)
	RemoveUser(ctx context.Context, p core.Principal, id core.UserID) (team.Left, error)
}

// Config wires a Service.
type Config struct {
	Store *store.Store
	Audit core.AuditLog
	Clock core.Clock // default: the system clock
	// Approvals and Policies may be set later with Use (the policy store takes the service as its gate), Team with
	// UseTeam (the team service takes it as its gate).
	Approvals Holder
	Policies  Activator
	Team      Team
	// Expiry is how long a held change waits for its second person (0: approvals.DefaultExpiry).
	Expiry time.Duration
	// Tx runs fn in one transaction scoped to wsp (default: Store.WithWorkspace).
	Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
}

// Service implements core.ActivationGate, the team settings and the two internal ops.
type Service struct{ cfg Config }

var (
	_ core.ActivationGate = (*Service)(nil)
	_ team.Gate           = (*Service)(nil)
)

// New checks cfg and returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Audit == nil {
		return nil, errors.New("twoperson: Store and Audit are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Tx == nil {
		cfg.Tx = cfg.Store.WithWorkspace
	}
	return &Service{cfg: cfg}, nil
}

// Use sets the approval service and the policy store once both exist.
func (s *Service) Use(h Holder, a Activator) { s.cfg.Approvals, s.cfg.Policies = h, a }

// UseTeam sets the team service once it exists.
func (s *Service) UseTeam(t Team) { s.cfg.Team = t }

// Ops returns the internal ops this service runs, for pipeline.Config.InternalOps.
func (s *Service) Ops() core.InternalOps {
	return core.InternalOps{core.OpPolicyActivate: activateOp{s}, core.OpSettingsTeam: settingsOp{s}, core.OpTeamMember: memberOp{s}}
}

// With returns ops with this service's ops added, for pipeline.Config.InternalOps.
func (s *Service) With(ops core.InternalOps) core.InternalOps {
	out := core.InternalOps{}
	maps.Copy(out, ops)
	maps.Copy(out, s.Ops())
	return out
}

// OpNames lists the ops for approvals.Config.InternalOps and RuleOps.
func OpNames() []string {
	return []string{core.OpPolicyActivate, core.OpSettingsTeam, core.OpTeamMember}
}

// RuleOps lists the ops held under the two-person rule, for approvals.Config.RuleOps: this service's, and
// kelso.settings.confirmations@1, which the confirmation service holds and registers as an internal op (without it
// holding it fails closed), so its requester's own user never decides it.
func RuleOps() []string { return append(OpNames(), core.OpSettingsConfirmations) }

// Settings is the team settings as stored and as in effect.
type Settings struct {
	// TwoPerson is the rule in effect: On or Off.
	TwoPerson string
	// Stored is the stored value, empty when nobody has chosen (then the rule is off).
	Stored string
	// Admins counts the active owners and admins.
	Admins int
	// InviteTTL is how long a new invite may stay open: InviteTTLStored, or team.DefaultInviteTTL when unset.
	InviteTTL time.Duration
	// InviteTTLStored is the workspace's own setting, 0 when unset.
	InviteTTLStored time.Duration
}

// MinInviteTTL is the shortest invite lifetime (the column's check: an invite open less than a minute can't be sent).
const MinInviteTTL = time.Minute

// Holding reports whether the rule holds a widening now: in effect and with a second person to ask.
func (t Settings) Holding() bool { return t.TwoPerson == On && t.Admins >= MinAdmins }

// Undecided reports whether the rule could hold something and nobody has chosen whether it does.
func (t Settings) Undecided() bool { return t.Stored == "" && t.Admins >= MinAdmins }

func settingsOf(row store.TeamSettingsGetRow) Settings {
	t := Settings{Stored: row.TwoPerson, Admins: int(row.Admins), InviteTTL: team.DefaultInviteTTL}
	if row.InviteTtlS != nil {
		t.InviteTTLStored = time.Duration(*row.InviteTtlS) * time.Second
		t.InviteTTL = t.InviteTTLStored
	}
	t.TwoPerson = Off
	if row.TwoPerson == On {
		t.TwoPerson = On
	}
	return t
}

func (s *Service) tx(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
	err := s.cfg.Tx(ctx, wsp, fn)
	var ke *kelso.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ke):
		return ke
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// Settings returns the workspace's team settings.
func (s *Service) Settings(ctx context.Context, wsp core.WorkspaceID) (Settings, error) {
	var t Settings
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		row, err := q.TeamSettingsGet(ctx, string(wsp))
		t = settingsOf(row)
		return err
	})
	return t, err
}

// SetTwoPerson changes the rule for p (an owner or admin; the caller checks the scope and the step-up). Turning it
// on, or off while it holds nothing, is written at once (settings.team_changed); turning it off while it holds is a
// widening, held as kelso.settings.team@1 for another owner or admin: the held approval is returned. Whether the rule
// holds is decided against the settings the change replaces, read with the workspace's row locked in the transaction
// that writes it, so another admin turning the rule on meanwhile can't let a request turn it off unheld.
func (s *Service) SetTwoPerson(ctx context.Context, p core.Principal, value string) (Settings, *core.Approval, error) {
	if value != On && value != Off {
		return Settings{}, nil, kelso.New(problem.InvalidInput, "two_person")
	}
	wsp := p.Workspace
	var t Settings
	held := false
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		cur, err := lockSettings(ctx, q, wsp)
		if err != nil {
			return err
		}
		if value == Off && cur.Holding() {
			t, held = cur, true
			return nil
		}
		if err := s.write(ctx, q, wsp, p.ID, cur, value, ""); err != nil {
			return err
		}
		row, err := q.TeamSettingsGet(ctx, string(wsp))
		t = settingsOf(row)
		return err
	})
	if err != nil || !held {
		return t, nil, err
	}
	a, err := s.hold(ctx, p, core.OpSettingsTeam, map[string]string{"two_person": Off, teamBase: t.TwoPerson},
		"Turn the two-person rule off", []string{"widening changes would no longer need a second owner or admin"})
	if err != nil {
		return Settings{}, nil, err
	}
	return t, &a, nil
}

// lockSettings reads the workspace's team settings with its row locked until q's transaction ends.
func lockSettings(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (Settings, error) {
	row, err := q.TeamSettingsLock(ctx, string(wsp))
	return settingsOf(store.TeamSettingsGetRow(row)), err
}

// SetInviteTTL changes how long a new invite may stay open, for p (an owner or admin; the caller checks the scope).
// stepped says the request carries p's step-up. Whether ttl lengthens the lifetime is decided against the lifetime
// it replaces, read with the workspace's row locked in the transaction that writes it, so a change another admin
// makes meanwhile can't turn a request into an unchecked lengthening. Shortening, or keeping, the lifetime is
// written at once (settings.team_changed). Lengthening it needs the step-up and, while the rule holds, is held as
// kelso.settings.team@1 for another owner or admin: the held approval is returned. The column stores seconds as an
// integer, which bounds it above.
func (s *Service) SetInviteTTL(ctx context.Context, p core.Principal, ttl time.Duration, stepped bool) (Settings, *core.Approval, error) {
	if ttl < MinInviteTTL || ttl%time.Second != 0 || ttl/time.Second > math.MaxInt32 {
		return Settings{}, nil, kelso.New(problem.InvalidInput, "invite_ttl: whole seconds, at least 60")
	}
	wsp := p.Workspace
	var t Settings
	held := false
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		cur, err := lockSettings(ctx, q, wsp)
		if err != nil {
			return err
		}
		if ttl > cur.InviteTTL {
			if !stepped {
				return kelso.New(problem.StepUpRequired, "letting invites stay open longer needs step-up")
			}
			if cur.Holding() {
				t, held = cur, true
				return nil
			}
		}
		if err := s.writeInviteTTL(ctx, q, wsp, p.ID, cur, ttl, ""); err != nil {
			return err
		}
		row2, err := q.TeamSettingsGet(ctx, string(wsp))
		t = settingsOf(row2)
		return err
	})
	if err != nil || !held {
		return t, nil, err
	}
	words := team.DurationWords(ttl)
	a, err := s.hold(ctx, p, core.OpSettingsTeam, map[string]string{"invite_ttl": strconv.FormatInt(int64(ttl/time.Second), 10),
		teamBase: ttlBase(t)},
		"Let invites stay open for "+words, []string{"a new invite link would stay usable longer, up to " + words})
	if err != nil {
		return Settings{}, nil, err
	}
	return t, &a, nil
}

// writeInviteTTL stores the invite lifetime in place of was's (read under TeamSettingsLock) and appends
// settings.team_changed, in q's transaction. approval names the held change that runs it, if any.
func (s *Service) writeInviteTTL(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, by core.PrincipalID, was Settings, ttl time.Duration, approval core.ApprovalID) error {
	secs := int64(ttl / time.Second)
	if n, err := q.TeamInviteTTLSet(ctx, int32(secs), string(wsp)); err != nil || n != 1 { //nolint:gosec // G115: SetInviteTTL and the approval check it against MaxInt32
		return errors.Join(err, errors.New("twoperson: workspace row"))
	}
	f := map[string]any{"invite_ttl": secs, "previous_invite_ttl": int64(was.InviteTTL / time.Second), "actor": string(by)}
	if approval != "" {
		f["approval"] = string(approval)
	}
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig, Event: audit.EventSettingsTeamChanged,
		Time: s.cfg.Clock.Now().UTC(), Fields: f})
}

// write stores value in place of was's rule (read under lockSettings) and appends settings.team_changed, in q's
// transaction. approval names the held change that ran it, if any.
func (s *Service) write(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, by core.PrincipalID, was Settings, value string, approval core.ApprovalID) error {
	if n, err := q.TeamSettingsSet(ctx, value, string(wsp)); err != nil || n != 1 {
		return errors.Join(err, errors.New("twoperson: workspace row"))
	}
	f := map[string]any{"two_person": value, "previous": was.TwoPerson, "actor": string(by)}
	if approval != "" {
		f["approval"] = string(approval)
	}
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig, Event: audit.EventSettingsTeamChanged,
		Time: s.cfg.Clock.Now().UTC(), Fields: f})
}

// approvedKey marks the context of an approved activation (activateOp): the gate lets that version through.
type approvedKey struct{}

type approved struct {
	wsp     core.WorkspaceID
	version int
}

// Check implements core.ActivationGate: inside the activation's transaction q, under the policy lock, it reads the
// settings there and opens no transaction of its own.
func (s *Service) Check(ctx context.Context, q *store.Queries, _ core.Principal, wsp core.WorkspaceID, change core.PolicyChangeClass) (bool, error) {
	if len(change.PersonalWidening) > 0 {
		return false, kelso.New(problem.PersonalConnection, "the change widens a member's personal connection")
	}
	if !change.Widening {
		return false, nil
	}
	if a, ok := ctx.Value(approvedKey{}).(approved); ok && a.wsp == wsp && a.version == change.Version {
		return false, nil
	}
	if q == nil {
		return false, kelso.New(problem.Internal, "twoperson: the activation has no transaction")
	}
	row, err := q.TeamSettingsGet(ctx, string(wsp))
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	if !settingsOf(row).Holding() {
		return false, nil
	}
	if change.Version <= 0 {
		return false, kelso.New(problem.Internal, "twoperson: the activation names no version")
	}
	return true, nil
}

// Hold implements core.ActivationGate: the activation Check held, as an approval binding the version and the
// active version it replaces (core.NoActiveVersion when there is none).
func (s *Service) Hold(ctx context.Context, p core.Principal, wsp core.WorkspaceID, change core.PolicyChangeClass) (core.Approval, error) {
	if p.Workspace != wsp || change.Version <= 0 {
		return core.Approval{}, kelso.New(problem.Internal, "twoperson: the activation to hold")
	}
	active := change.ActiveETag
	if active == "" {
		active = core.NoActiveVersion
	}
	bind := map[string]string{"version": strconv.Itoa(change.Version), "active": active}
	if len(change.OwnerWidening) > 0 {
		// The personal connections the requester, their owner, confirmed widening with this request's step-up: the
		// run widens no other (policy.Store's activation checks).
		cons := make([]string, len(change.OwnerWidening))
		for i, c := range change.OwnerWidening {
			cons[i] = string(c)
		}
		slices.Sort(cons)
		bind[ownerWideningKey] = strings.Join(cons, ",")
	}
	return s.hold(ctx, p, core.OpPolicyActivate, bind, "Activate policy version "+strconv.Itoa(change.Version), change.Reasons)
}

// Holds reports, in q's transaction, whether the rule holds a widening now: in effect, with a second owner or admin
// to ask (the workspace settings' raise of an approval limit, admin.SettingsRule).
func (s *Service) Holds(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (bool, error) {
	if q == nil {
		return false, kelso.New(problem.Internal, "twoperson: the change has no transaction")
	}
	row, err := q.TeamSettingsGet(ctx, string(wsp))
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	return settingsOf(row).Holding(), nil
}

// HoldFor holds a change of p as an approval of op for another owner or admin, as the rule holds its own (hold): for
// the internal ops another package runs under the same rule (kelso.settings.confirmations@1, held whatever
// team.two_person says, and kelso.passkey.enrol@1). The op must be registered with the approval service.
func (s *Service) HoldFor(ctx context.Context, p core.Principal, op string, bind map[string]string, summary string, reasons []string) (core.Approval, error) {
	return s.hold(ctx, p, op, bind, summary, reasons)
}

// hold holds a change of p as an approval of op for another owner or admin: the floor's human-only rule (a passkey
// or the workspace's confirmation, never the requester's own user, never in a group). bind is the op's input and
// what the approver signs.
func (s *Service) hold(ctx context.Context, p core.Principal, op string, bind map[string]string, summary string, reasons []string) (core.Approval, error) {
	if s.cfg.Approvals == nil {
		return core.Approval{}, kelso.New(problem.Internal, "twoperson: approvals are not wired")
	}
	wsp := p.Workspace
	input, err := json.Marshal(bind)
	if err != nil {
		return core.Approval{}, kelso.Wrap(problem.Internal, err, "")
	}
	id, ver, _ := strings.Cut(op, "@")
	v, _ := strconv.Atoi(ver)
	dh, err := grant.DescriptorHash(string(wsp), core.ApprovalTarget(wsp, ""), op, input)
	if err != nil {
		return core.Approval{}, kelso.Wrap(problem.Internal, err, "")
	}
	now := s.cfg.Clock.Now()
	args := map[string]any{}
	for k, x := range bind {
		args[k] = x
	}
	d := core.Descriptor{Workspace: wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: p, Now: now,
		Op: &core.OpRef{ID: id, Version: v, Kind: "write", Risk: 4}, Args: args, Targets: map[string][]string{},
		Session: core.SessionRef{ID: p.Session, Taint: core.TaintNone}}
	// An owner's widening of their own personal connection is decided on kelso's page only, never through a client
	// app (35 Client approvals): it widens what the owner's own connection lets through.
	dec := core.Decision{Outcome: core.OutcomeAsk, Rules: []string{Rule}, Floor: true, NoBatch: true, ExpiresIn: s.cfg.Expiry,
		Approvers: core.ApproverSpec{Roles: []string{store.RoleOwner, store.RoleAdmin}, HumanOnly: true, OneTouch: true,
			KelsoPageOnly: bind[ownerWideningKey] != ""}}
	text := strings.Join(reasons, "\n")
	return s.cfg.Approvals.Hold(ctx, core.HoldRequest{Call: core.CallID(ids.New(ids.PrefixCall)), Descriptor: d, Decision: dec,
		DH: [32]byte(dh), Bind: bind, N: 1, Summary: summary, Preview: previewOf(text), Input: input,
		Origin: core.OfNoService()})
}

// ownerWideningKey binds, in a held activation, the personal connections its requester confirmed widening as their
// owner (comma-separated ids, sorted); absent when it widens none.
const ownerWideningKey = "owner_widening"

// activateOp runs an approved kelso.policy.activate@1: the version the approval binds, against the active version
// it replaced, as its requester (the approval stands for the step-up the activation needs).
type activateOp struct{ s *Service }

// OwnTransactions implements core.OwnTxOp: Activate records a refusal after its transaction rolled back, and brackets
// its commit for the policy cache.
func (activateOp) OwnTransactions() {}

func (o activateOp) Execute(ctx context.Context, _ *store.Queries, a core.Approval) ([]byte, error) {
	if o.s.cfg.Policies == nil {
		return nil, kelso.New(problem.Internal, "twoperson: policies are not wired")
	}
	version, err := strconv.Atoi(a.Bind["version"])
	if err != nil || version <= 0 || a.Connection != "" || a.Bind["active"] == "" {
		return nil, kelso.New(problem.Conflict, "the activation does not match its approval")
	}
	actx := context.WithValue(core.WithApproved(ctx, a.ID), approvedKey{}, approved{wsp: a.Workspace, version: version})
	if v := a.Bind[ownerWideningKey]; v != "" {
		var cons []core.ConnectionID
		for c := range strings.SplitSeq(v, ",") {
			cons = append(cons, core.ConnectionID(c))
		}
		actx = core.WithOwnerConfirmed(actx, cons)
	}
	v, err := o.s.cfg.Policies.Activate(actx, a.Workspace, version, a.Requester.Root(), a.Bind["active"], true)
	if err != nil {
		var h *core.HeldError
		if errors.As(err, &h) {
			return nil, kelso.New(problem.Conflict, "the activation was held again")
		}
		return nil, err
	}
	return json.Marshal(map[string]any{"version": v.Version})
}

// teamBase is the key of a held team settings change's base: the value of the setting it replaces, as it was when
// the change was held (ttlBase, or the rule's on or off).
const teamBase = "base"

// ttlBase is the invite lifetime in t as a held change's base, in seconds.
func ttlBase(t Settings) string { return strconv.FormatInt(int64(t.InviteTTL/time.Second), 10) }

// baseChanged refuses a held team settings change whose base is no longer in place.
func baseChanged() error {
	return kelso.New(problem.Conflict, "the team setting changed since this was asked; ask again")
}

// settingsOp runs an approved kelso.settings.team@1 in the execution's transaction, only while the setting it
// replaces is still as it was when held (its base): an old lengthening approved after another admin shortened the
// lifetime doesn't lengthen it again.
type settingsOp struct{ s *Service }

func (o settingsOp) Execute(ctx context.Context, q *store.Queries, a core.Approval) ([]byte, error) {
	if a.Connection != "" || q == nil || len(a.Bind) != 2 || a.Bind[teamBase] == "" {
		return nil, kelso.New(problem.Conflict, "the settings change does not match its approval")
	}
	if v, ok := a.Bind["invite_ttl"]; ok {
		secs, err := strconv.ParseInt(v, 10, 32)
		if err != nil || secs < int64(MinInviteTTL/time.Second) {
			return nil, kelso.New(problem.Conflict, "the settings change does not match its approval")
		}
		was, err := lockSettings(ctx, q, a.Workspace)
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if ttlBase(was) != a.Bind[teamBase] {
			return nil, baseChanged()
		}
		if err := o.s.writeInviteTTL(ctx, q, a.Workspace, a.Requester.Root(), was, time.Duration(secs)*time.Second, a.ID); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		return json.Marshal(map[string]int64{"invite_ttl": secs})
	}
	value := a.Bind["two_person"]
	if value != On && value != Off {
		return nil, kelso.New(problem.Conflict, "the settings change does not match its approval")
	}
	was, err := lockSettings(ctx, q, a.Workspace)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if was.TwoPerson != a.Bind[teamBase] {
		return nil, baseChanged()
	}
	if err := o.s.write(ctx, q, a.Workspace, a.Requester.Root(), was, value, a.ID); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return json.Marshal(map[string]string{"two_person": value})
}

// approvedMemberKey marks the context of an approved member change (memberOp): the gate lets that change through.
type approvedMemberKey struct{}

type approvedMember struct {
	wsp core.WorkspaceID
	c   team.MemberChange
}

// CheckMember implements team.Gate: while the rule holds, every member change it covers is held. It reads the
// settings in the change's transaction q.
func (s *Service) CheckMember(ctx context.Context, q *store.Queries, p core.Principal, c team.MemberChange) (bool, error) {
	if a, ok := ctx.Value(approvedMemberKey{}).(approvedMember); ok && a.wsp == p.Workspace && a.c == c {
		return false, nil
	}
	if q == nil {
		return false, kelso.New(problem.Internal, "twoperson: the member change has no transaction")
	}
	row, err := q.TeamSettingsGet(ctx, string(p.Workspace))
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	return settingsOf(row).Holding(), nil
}

// HoldMember implements team.Gate: c as an approval of kelso.team.member@1 for another owner or admin.
func (s *Service) HoldMember(ctx context.Context, p core.Principal, c team.MemberChange) (core.Approval, error) {
	var summary, reason string
	switch c.Change {
	case team.MemberGrant:
		summary, reason = "Give "+string(c.User)+" the role "+c.Role, grantReason(c.Role)
		if p.Root() == core.PrincipalID(c.User) {
			summary = "Give themselves (" + string(c.User) + ") the role " + c.Role
		}
	case team.MemberRevoke:
		summary, reason = "Take the role "+c.Role+" from "+string(c.User), "one owner or admin fewer to hold the two-person rule"
	case team.MemberDisable:
		summary, reason = "Disable "+string(c.User), "one owner or admin fewer to hold the two-person rule"
	case team.MemberEnable:
		summary, reason = "Re-enable "+string(c.User), "their roles would count again"
	case team.MemberRemove:
		summary, reason = "Remove "+string(c.User), "one owner or admin fewer to hold the two-person rule"
	default:
		return core.Approval{}, kelso.New(problem.Internal, "twoperson: a member change that can't be held")
	}
	bind := map[string]string{"change": c.Change, "user": string(c.User)}
	if c.Role != "" {
		bind["role"] = c.Role
	}
	return s.hold(ctx, p, core.OpTeamMember, bind, summary, []string{reason})
}

// grantReason says what giving role widens.
func grantReason(role string) string {
	switch role {
	case store.RoleOwner, store.RoleAdmin:
		return "another person could approve the two-person rule's changes"
	case store.RoleAuditor:
		return "another person could read the whole audit log"
	}
	return "another person could decide approvals"
}

// memberOp runs an approved kelso.team.member@1 through the team service, as its requester: the service checks
// the requester's standing and the member's again, as for the requester's own request.
type memberOp struct{ s *Service }

// OwnTransactions implements core.OwnTxOp: a member change ends sessions on the identity side and reassigns approvals
// once it committed.
func (memberOp) OwnTransactions() {}

func (o memberOp) Execute(ctx context.Context, _ *store.Queries, a core.Approval) ([]byte, error) {
	t := o.s.cfg.Team
	if t == nil {
		return nil, kelso.New(problem.Internal, "twoperson: the team service is not wired")
	}
	c := team.MemberChange{Change: a.Bind["change"], User: core.UserID(a.Bind["user"]), Role: a.Bind["role"]}
	if a.Connection != "" || c.User == "" {
		return nil, kelso.New(problem.Conflict, "the member change does not match its approval")
	}
	root := a.Requester.Root()
	p := core.Principal{Workspace: a.Workspace, ID: root, Kind: "user", Chain: core.Chain{IDs: []core.PrincipalID{root}}}
	// The approver's touch over this exact change (a passkey, or the upstream confirmation in an idp workspace: the
	// rule's approvals are human-only) is the fresh step-up a change to an owner's role asks for when it runs; the
	// requester gave their own when the change was held (the team service asks before it holds).
	actx := context.WithValue(core.WithStepUp(core.WithApproved(ctx, a.ID)), approvedMemberKey{}, approvedMember{wsp: a.Workspace, c: c})
	var err error
	switch c.Change {
	case team.MemberGrant:
		_, err = t.GrantRole(actx, p, c.User, c.Role)
	case team.MemberRevoke:
		_, err = t.RevokeRole(actx, p, c.User, c.Role)
	case team.MemberDisable:
		disabled := core.UserDisabled
		_, err = t.Update(actx, p, c.User, nil, &disabled)
	case team.MemberEnable:
		active := core.UserActive
		_, err = t.Update(actx, p, c.User, nil, &active)
	case team.MemberRemove:
		_, err = t.RemoveUser(actx, p, c.User)
	default:
		return nil, kelso.New(problem.Conflict, "the member change does not match its approval")
	}
	var h *core.HeldError
	if errors.As(err, &h) {
		return nil, kelso.New(problem.Conflict, "the member change was held again")
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(a.Bind)
}

// previewOf is a held change's preview: what it widens, by reason (rules, sections and paths, never values).
func previewOf(text string) kit.Preview { return kit.Preview{Text: text} }
