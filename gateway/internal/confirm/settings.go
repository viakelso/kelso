package confirm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// The confirmation settings (ADR-0027 §4, §6, §7). They change in two ways:
//
//   - the host command (kelso-gateway admin confirmations set; SetSettings, ChangeOptions.Host): host access is the
//     root of trust, as for enrol codes, so it writes at once, whatever the workspace has;
//   - an owner's API call (PUT /v1/admin/settings/confirmations; Change), made with a confirmation in the current
//     method (the request's step-up, and under floor_passkey its passkey half as well), and always held as
//     kelso.settings.confirmations@1 for a second owner or admin, whether or not the two-person rule is on. A
//     workspace with one owner or admin has nobody to ask: the API refuses (host_only) and the host command works.
//
// Every change ends the open challenges and the built but unsigned statements at once (each challenge also records
// its method, and is checked against the current one when spent), and appends settings.confirmations_changed.

// RuleHolder holds a change for a second owner or admin under the two-person rule's terms (*twoperson.Service).
type RuleHolder interface {
	HoldFor(ctx context.Context, p core.Principal, op string, bind map[string]string, summary string, reasons []string) (core.Approval, error)
}

// Ops returns the internal ops this service runs, for pipeline.Config.InternalOps.
func (s *Service) Ops() core.InternalOps {
	return core.InternalOps{core.OpSettingsConfirmations: settingsOp{s}, core.OpPasskeyEnrol: enrolOp{s}}
}

// With returns ops with this service's ops added, for pipeline.Config.InternalOps.
func (s *Service) With(ops core.InternalOps) core.InternalOps {
	out := core.InternalOps{}
	maps.Copy(out, ops)
	maps.Copy(out, s.Ops())
	return out
}

// OpNames lists the ops for approvals.Config.InternalOps.
func OpNames() []string { return []string{core.OpSettingsConfirmations, core.OpPasskeyEnrol} }

// RuleOps lists this service's ops whose requester's own user never decides them, for approvals.Config.RuleOps
// (kelso.settings.confirmations@1 is in twoperson.RuleOps already).
func RuleOps() []string { return []string{core.OpPasskeyEnrol} }

// same reports settings that confirm the same way (the acknowledgement's text aside).
func (st Settings) same(o Settings) bool {
	return st.Method == o.Method && st.FloorPasskey == o.FloorPasskey && st.AllowPasswordOnly == o.AllowPasswordOnly
}

// base is the fingerprint of settings a held change replaces: it runs only while they are still in place.
// ETag is the settings' entity tag (GET and PUT /v1/admin/settings/confirmations): their base, quoted.
func (st Settings) ETag() string { return `"` + st.base() + `"` }

func (st Settings) base() string {
	b, _ := json.Marshal([]any{st.Method, st.FloorPasskey, st.AllowPasswordOnly})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

// widens lists how next weakens the confirmations against cur (ADR-0027 §4), for the held change's preview. A
// method switch is listed whichever way it goes: either way the other method takes over every confirmation.
func widens(cur, next Settings) []string {
	var why []string
	if cur.Method != next.Method {
		why = append(why, "every confirmation moves from "+string(cur.Method)+" to "+string(next.Method))
	}
	if cur.FloorPasskey && !next.FloorPasskey {
		why = append(why, "floor actions would no longer need a passkey as well")
	}
	if !cur.AllowPasswordOnly && next.AllowPasswordOnly {
		why = append(why, "a password alone at the provider would confirm")
	}
	return why
}

// ChangeOptions say how a settings change was made.
type ChangeOptions struct {
	// Host is the host command: written at once, with no confirmation and no second person.
	Host bool
	// Acknowledged is the explicit acknowledgement allow_password_only needs (ADR-0027 §6: --accept-password-only, a
	// typed confirmation in the web admin).
	Acknowledged bool
	// IfMatch is the settings' ETag the caller saw; settings that changed since are a conflict. Empty skips the check.
	IfMatch string
}

// SetSettings writes the workspace's confirmation settings as the host (kelso-gateway admin confirmations set), or for
// the tests of other packages: at once, ending open challenges and statements, with settings.confirmations_changed in
// the same transaction. by is "" for the host.
func (s *Service) SetSettings(ctx context.Context, st Settings, by core.PrincipalID) error {
	_, err := s.SetHost(ctx, st, ChangeOptions{Host: true, Acknowledged: true}, by)
	return err
}

// SetHost is SetSettings with its options; it returns the settings in effect.
func (s *Service) SetHost(ctx context.Context, next Settings, o ChangeOptions, by core.PrincipalID) (Settings, error) {
	if err := s.needProvider(ctx, next); err != nil {
		return Settings{}, err
	}
	err := s.tx(ctx, func(q *store.Queries) error {
		cur, err := s.settingsIn(ctx, q)
		if err != nil {
			return err
		}
		if err := s.checkSettings(cur, &next, o, by); err != nil {
			return err
		}
		return s.write(ctx, q, cur, next, by, "", "host")
	})
	if err != nil {
		return Settings{}, err
	}
	return s.Settings(ctx)
}

// checkSettings validates next against cur. Allowing password-only sign-ins needs the acknowledgement, recorded with
// who gave it and when; settings that keep allowing them keep the one given then.
func (s *Service) checkSettings(cur Settings, next *Settings, o ChangeOptions, by core.PrincipalID) error {
	switch next.Method {
	case core.ConfirmPasskey, core.ConfirmUpstream, core.ConfirmPerPerson:
	default:
		return kelso.New(problem.InvalidInput, "method must be passkey, upstream or per_person")
	}
	switch {
	case !next.AllowPasswordOnly:
		next.PasswordOnlyAck = ""
	case cur.AllowPasswordOnly:
		next.PasswordOnlyAck = cur.PasswordOnlyAck
	case !o.Acknowledged:
		return kelso.New(problem.InvalidInput,
			"allow_password_only needs the acknowledgement that a password alone at the provider would confirm (acknowledged)")
	default:
		who := "host"
		if by != "" {
			who = string(by)
		}
		next.PasswordOnlyAck = who + " " + s.now().Format(time.RFC3339)
	}
	return nil
}

// write replaces the settings cur with next in q's transaction: settings.confirmations_changed, and, when anything
// changed, every open challenge and unsigned statement ends. approval names the held change that ran it, if any.
func (s *Service) write(ctx context.Context, q *store.Queries, cur, next Settings, by core.PrincipalID, approval core.ApprovalID, via string) error {
	if cur.same(next) {
		return nil
	}
	now := s.now()
	next.MethodChangedAt = cur.MethodChangedAt
	if next.Method != cur.Method {
		at := now.UTC()
		next.MethodChangedAt = &at
	}
	doc, err := json.Marshal(next)
	if err != nil {
		return internal("encode settings", err)
	}
	if n, err := q.ConfirmSetSettings(ctx, doc, s.wsp()); err != nil {
		return internal("write settings", err)
	} else if n != 1 {
		return kelso.New(problem.NotFound, "workspace")
	}
	ended, err := q.ConfirmInvalidateOpen(ctx, now, s.wsp())
	if err != nil {
		return internal("end challenges", err)
	}
	statements, err := q.ConfirmInvalidateStatements(ctx, now, s.wsp())
	if err != nil {
		return internal("end statements", err)
	}
	f := map[string]any{"method": string(next.Method), "floor_passkey": onOff(next.FloorPasskey),
		"allow_password_only": next.AllowPasswordOnly, "previous_method": string(cur.Method),
		"previous_floor_passkey": onOff(cur.FloorPasskey), "previous_allow_password_only": cur.AllowPasswordOnly,
		"via": via, "challenges_ended": ended, "statements_ended": statements}
	if next.PasswordOnlyAck != "" {
		f["password_only_ack"] = next.PasswordOnlyAck
	}
	if by != "" {
		f["by"] = string(by)
	}
	if approval != "" {
		f["approval"] = string(approval)
	}
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAdmin,
		Event: audit.EventSettingsConfirmationsChanged, Time: now, Fields: f})
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// Change is an owner's change of the settings through the API (PUT /v1/admin/settings/confirmations): made with a
// confirmation in the current method (ctx carries the request's own verified step-up, core.SteppedUp), and held as
// kelso.settings.confirmations@1 for a second owner or admin, which is returned. Nothing changes until that
// approval runs. Settings equal to the current ones are returned as they are.
func (s *Service) Change(ctx context.Context, p core.Principal, next Settings, o ChangeOptions) (Settings, *core.Approval, error) {
	if p.Workspace != s.cfg.Workspace {
		return Settings{}, nil, kelso.New(problem.WorkspaceMismatch, "")
	}
	if p.Root().Kind() != ids.KindUser || !slices.Contains(p.Roles, store.RoleOwner) {
		return Settings{}, nil, kelso.New(problem.InsufficientScope, "the confirmation settings are changed by an owner")
	}
	if o.Host {
		return Settings{}, nil, kelso.New(problem.Internal, "confirm: the API is not the host")
	}
	cur, err := s.Settings(ctx)
	if err != nil {
		return Settings{}, nil, err
	}
	if o.IfMatch != "" && o.IfMatch != cur.ETag() {
		return Settings{}, nil, kelso.New(problem.Conflict, "the confirmation settings changed; reload them")
	}
	if err := s.checkSettings(cur, &next, o, p.Root()); err != nil {
		return Settings{}, nil, err
	}
	if cur.same(next) {
		return cur, nil, nil
	}
	if err := s.needProvider(ctx, next); err != nil {
		return Settings{}, nil, err
	}
	if !core.SteppedUp(ctx) {
		return Settings{}, nil, kelso.New(problem.StepUpRequired, "changing how confirmations work needs a confirmation in the current method")
	}
	if s.cfg.Rule == nil {
		return Settings{}, nil, kelso.New(problem.Internal, "confirm: the two-person rule is not wired")
	}
	var admins int32
	if err := s.tx(ctx, func(q *store.Queries) error {
		row, err := q.TeamSettingsGet(ctx, s.wsp())
		admins = row.Admins
		return err
	}); err != nil {
		return Settings{}, nil, internal("count admins", err)
	}
	if admins < 2 {
		return Settings{}, nil, kelso.New(problem.HostOnly,
			"with one owner or admin the confirmation settings change only with kelso-gateway admin confirmations set")
	}
	if next.Method == core.ConfirmPasskey && cur.Method != core.ConfirmPasskey {
		if err := s.needPasskey(ctx, core.UserID(p.Root())); err != nil {
			return Settings{}, nil, err
		}
	}
	bind := map[string]string{"method": string(next.Method), "floor_passkey": onOff(next.FloorPasskey),
		"allow_password_only": strconv.FormatBool(next.AllowPasswordOnly), "base": cur.base()}
	if next.PasswordOnlyAck != "" {
		bind["password_only_ack"] = next.PasswordOnlyAck
	}
	why := widens(cur, next)
	if len(why) == 0 {
		why = []string{"floor actions would need a passkey as well"}
	}
	a, err := s.cfg.Rule.HoldFor(ctx, p, core.OpSettingsConfirmations, bind, "Change how confirmations work", why)
	if err != nil {
		return Settings{}, nil, err
	}
	return cur, &a, nil
}

// needProvider refuses the upstream method in a workspace without an upstream provider: nothing could confirm.
// per_person needs none: without a provider everyone confirms with a passkey.
func (s *Service) needProvider(ctx context.Context, next Settings) error {
	if next.Method != core.ConfirmUpstream {
		return nil
	}
	if s.cfg.Upstream == nil {
		return kelso.New(problem.Conflict, "the workspace has no upstream provider")
	}
	ps, err := s.cfg.Upstream.Providers(ctx)
	if err != nil {
		return err
	}
	if len(ps) == 0 {
		return kelso.New(problem.Conflict, "add the workspace's upstream provider first (kelso-gateway admin upstream set)")
	}
	return nil
}

// needPasskey refuses a switch to passkey by an owner without a passkey (ADR-0027 §4): the API can't lock the
// workspace out; the host command can always switch.
func (s *Service) needPasskey(ctx context.Context, user core.UserID) error {
	has, err := s.hasPasskey(ctx, user)
	if err != nil {
		return err
	}
	if !has {
		return kelso.New(problem.Conflict, "register a passkey before switching confirmations to passkey, or use kelso-gateway admin confirmations set")
	}
	return nil
}

// hasPasskey reports whether user has a passkey that reaches the workspace.
func (s *Service) hasPasskey(ctx context.Context, user core.UserID) (bool, error) {
	if s.cfg.Directory == nil {
		return false, kelso.New(problem.Internal, "confirm: the passkey directory is not wired")
	}
	pks, err := s.cfg.Directory.ForUser(ctx, s.cfg.Workspace, user)
	if kelso.CodeOf(err) == problem.NotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(pks) > 0, nil
}

// settingsOp runs an approved kelso.settings.confirmations@1 in one transaction, as its requester: only
// while the requester is still an active owner, while the settings it replaces are still in place (otherwise conflict, and the requester asks again), and a switch
// to passkey only while the requester still has a passkey.
type settingsOp struct{ s *Service }

// OwnTransactions implements core.OwnTxOp: a switch to passkey asks the identity side for the requester's first.
func (settingsOp) OwnTransactions() {}

func (o settingsOp) Execute(ctx context.Context, _ *store.Queries, a core.Approval) (out []byte, err error) {
	var noPasskey error // refused below, once the requester and the settings are found as they were
	if core.ConfirmMethod(a.Bind["method"]) == core.ConfirmPasskey {
		noPasskey = o.s.needPasskey(ctx, core.UserID(a.Requester.Root()))
	}
	err = o.s.tx(ctx, func(q *store.Queries) error {
		out, err = o.change(ctx, q, a, noPasskey)
		return err
	})
	return out, err
}

func (o settingsOp) change(ctx context.Context, q *store.Queries, a core.Approval, noPasskey error) ([]byte, error) {
	s := o.s
	next := Settings{Method: core.ConfirmMethod(a.Bind["method"]), FloorPasskey: a.Bind["floor_passkey"] == "on",
		AllowPasswordOnly: a.Bind["allow_password_only"] == "true", PasswordOnlyAck: a.Bind["password_only_ack"]}
	if a.Connection != "" || a.Workspace != s.cfg.Workspace || (next.AllowPasswordOnly && next.PasswordOnlyAck == "") {
		return nil, kelso.New(problem.Conflict, "the settings change does not match its approval")
	}
	switch next.Method {
	case core.ConfirmPasskey, core.ConfirmUpstream, core.ConfirmPerPerson:
	default:
		return nil, kelso.New(problem.Conflict, "the settings change does not match its approval")
	}
	cur, err := s.settingsIn(ctx, q)
	if err != nil {
		return nil, err
	}
	if cur.base() != a.Bind["base"] {
		return nil, kelso.New(problem.Conflict, "the confirmation settings changed since this was asked; ask again")
	}
	by := a.Requester.Root()
	// Only an owner asks for it (Change), and only while still one does it run: the rule's claim checks an owner or
	// admin, which a demoted owner still is.
	us, err := q.ApprovalUserState(ctx, s.wsp(), string(by))
	if err != nil {
		return nil, internal("requester state", err)
	}
	if len(us) == 0 || us[0].Status != "active" || !slices.Contains(us[0].Roles, store.RoleOwner) {
		return nil, kelso.New(problem.LevelRequired, "the requester is no longer an owner; an owner asks again")
	}
	if next.Method == core.ConfirmPasskey && cur.Method != core.ConfirmPasskey {
		if noPasskey != nil {
			return nil, noPasskey
		}
	}
	if err := s.write(ctx, q, cur, next, by, a.ID, "api"); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"method": next.Method, "floor_passkey": next.FloorPasskey,
		"allow_password_only": next.AllowPasswordOnly})
}
