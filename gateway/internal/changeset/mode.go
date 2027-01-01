package changeset

import (
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Lifetimes are the minutes a setup mode may be opened or extended for (30 Setup mode: 15 preselected, 30 or 60;
// never longer).
var Lifetimes = []int{15, 30, 60}

// Why a mode ended.
const (
	EndEnded               = "ended"
	EndExpired             = "expired"
	EndSignedOut           = "signed_out"
	EndAgentEnded          = "agent_ended"
	EndConfirmationChanged = "confirmation_changed"
)

// Mode is a setup mode as the API shows it (the SetupMode schema).
type Mode struct {
	ID        string     `json:"id"`
	Agent     Actor      `json:"agent"`
	OpenedBy  string     `json:"opened_by"`
	OpenedAt  time.Time  `json:"opened_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	EndReason string     `json:"end_reason,omitempty"`
	ChangeSet string     `json:"change_set"`

	// The person the agent acts as while the mode is open: their roles and scopes when they opened it, narrowed by
	// Current to those they still hold.
	Scopes []string `json:"-"`
	Roles  []string `json:"-"`
}

// Open reports whether the mode is still open.
func (m Mode) Open() bool { return m.EndedAt == nil }

// AsOpener is the principal the agent's requests run as: the person who opened the mode, with the roles and scopes
// they had then and still hold (never wider than the person's own web session, then or now).
func (m Mode) AsOpener(wsp core.WorkspaceID) core.Principal {
	u := core.PrincipalID(m.OpenedBy)
	return core.Principal{Workspace: wsp, ID: u, Kind: ids.KindUser, Level: core.LevelStandard, Roles: slices.Clone(m.Roles),
		Scopes: slices.Clone(m.Scopes), Chain: core.Chain{IDs: []core.PrincipalID{u}}}
}

// Covers reports whether a principal is the mode's agent or descends from it (any chain that holds it).
func (m Mode) Covers(p core.Principal) bool {
	return m.Open() && p.Root() == core.PrincipalID(m.OpenedBy) && p.Chain.Contains(core.PrincipalID(m.Agent.Principal))
}

func modeView(r store.SetupMode) Mode {
	return Mode{ID: r.ID, Agent: Actor{Principal: r.AgentID, Name: r.AgentName}, OpenedBy: r.OpenedBy,
		OpenedAt: r.OpenedAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(), EndedAt: utc(r.EndedAt), EndReason: deref(r.EndReason),
		ChangeSet: r.ChangeSetID, Scopes: r.OpenerScopes, Roles: r.OpenerRoles}
}

// passkeysDigest is a digest of the ids of the user's passkeys that reach the workspace (through the
// PasskeyDirectory): a change of them ends setup mode.
func (s *Service) passkeysDigest(ctx context.Context, wsp core.WorkspaceID, user string) ([]byte, error) {
	if s.cfg.Passkeys == nil {
		return nil, kelso.New(problem.Internal, "setup mode: no passkey directory")
	}
	pks, err := s.cfg.Passkeys.ForUser(ctx, wsp, core.UserID(user))
	if err != nil && kelso.CodeOf(err) != problem.NotFound {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	idl := make([]string, len(pks))
	for i, pk := range pks {
		idl[i] = string(pk.ID)
	}
	slices.Sort(idl)
	h := sha256.Sum256([]byte(strings.Join(idl, "\n")))
	return h[:], nil
}

// OpenMode opens setup mode for the opener's agent agentID for minutes. The API has checked the touch and that it
// came from the opener's web session.
func (s *Service) OpenMode(ctx context.Context, wsp core.WorkspaceID, opener core.Principal, agentID string, minutes int) (Mode, error) {
	if !slices.Contains(Lifetimes, minutes) {
		return Mode{}, kelso.New(problem.InvalidInput, "minutes: 15, 30 or 60")
	}
	if opener.WebSession == "" || opener.ID != opener.Root() || opener.ID.Kind() != ids.KindUser {
		return Mode{}, kelso.New(problem.InsufficientScope, "setup mode is opened from your own web session")
	}
	if ids.Check(ids.PrefixAgent, agentID) != nil {
		return Mode{}, kelso.New(problem.InvalidInput, "agent: an agent's id (agt_…)")
	}
	var m Mode
	now := s.now()
	ext, err := s.external(ctx, wsp)
	if err != nil {
		return Mode{}, err
	}
	dg, err := s.passkeysDigest(ctx, wsp, string(opener.ID))
	if err != nil {
		return Mode{}, err
	}
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		a, err := q.GetAgent(ctx, string(wsp), agentID)
		if store.IsNotFound(err) || (err == nil && (a.OwnerUserID == nil || *a.OwnerUserID != string(opener.ID) || a.Status != "active")) {
			return kelso.New(problem.NotFound, "agent: one of your active agents")
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if open, err := q.SetupModeOpen(ctx, string(wsp)); err == nil {
			if reason := s.check(ctx, q, wsp, modeView(open), ext); reason == "" {
				return kelso.New(problem.Conflict, "a setup mode is already open; end it first")
			} else if err := s.end(ctx, q, wsp, modeView(open), reason, opener.ID); err != nil {
				return err
			}
		} else if !store.IsNotFound(err) {
			return kelso.Wrap(problem.Internal, err, "")
		}
		set := ids.New(ids.PrefixChangeSet)
		mid := ids.New(ids.PrefixSetupMode)
		title := "Setup mode for " + a.Name
		p := Proposal{Title: title, Summary: "Changes " + a.Name + " made in setup mode"}
		if err := s.insert(ctx, q, wsp, set, KindSetupMode, StatusOpen,
			core.Principal{ID: core.PrincipalID(a.ID), Chain: core.Chain{IDs: []core.PrincipalID{opener.ID, core.PrincipalID(a.ID)}}},
			a.Name, p, Digest(set, title, "", "", p.Summary, nil), now, nil, &mid); err != nil {
			return err
		}
		exp := now.Add(time.Duration(minutes) * time.Minute)
		if err := q.SetupModeInsert(ctx, store.SetupModeInsertParams{WorkspaceID: string(wsp), ID: mid, AgentID: a.ID,
			AgentName: a.Name, OpenedBy: string(opener.ID), OpenerSession: opener.WebSession,
			OpenerScopes: slices.Clone(opener.Scopes), OpenerRoles: slices.Clone(opener.Roles), PasskeysDigest: dg,
			ChangeSetID: set, OpenedAt: now, ExpiresAt: exp}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		row, err := q.SetupModeGet(ctx, string(wsp), mid)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		m = modeView(row)
		return s.audit(ctx, q, wsp, "setup_mode.opened", map[string]any{"setup_mode": mid, "actor": string(opener.ID),
			"agent": a.ID, "minutes": minutes, "expires_at": exp, "change_set": set})
	})
	if err != nil {
		return Mode{}, err
	}
	s.event(ctx, wsp, string(opener.ID), "setup_mode.opened", m.ID)
	return m, nil
}

// check says why an open mode must end now, or "": past its end, the opener's web session signed out (sign-out
// everywhere included), the agent revoked, or the opener's passkeys changed. The last two come from ext (external),
// read before the caller's transaction.
func (s *Service) check(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, m Mode, ext map[string]string) string {
	now := s.now()
	if !now.Before(m.ExpiresAt) {
		return EndExpired
	}
	if _, err := q.SetupModeGet(ctx, string(wsp), m.ID); err != nil {
		return EndEnded // fail closed
	}
	// A mode opened after ext was read isn't in it: it was checked as it opened, and the next check reads it.
	if reason := ext[m.ID]; reason != "" {
		return reason
	}
	if ok, err := q.SetupModeAgentActive(ctx, string(wsp), m.Agent.Principal); err != nil || !ok {
		return EndAgentEnded
	}
	return ""
}

// external says, for the open mode, why it must end for a reason only the identity side knows: the opener's web
// session ended (EndSignedOut), or the opener's passkeys changed (EndConfirmationChanged); "" when neither. Web
// sessions and passkeys are identity-side rows, read through Sessions and Passkeys with connections of their own, so it
// runs before the caller's transaction, never inside one.
func (s *Service) external(ctx context.Context, wsp core.WorkspaceID) (map[string]string, error) {
	var row store.SetupMode
	found := false
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		row, err = q.SetupModeOpen(ctx, string(wsp))
		if store.IsNotFound(err) {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if !found {
		return nil, nil
	}
	reason := ""
	if s.cfg.Sessions == nil {
		reason = EndSignedOut // fail closed
	} else if ws, err := s.cfg.Sessions.WebSession(ctx, wsp, row.OpenerSession); err != nil || !ws.Live(s.now()) || string(ws.User) != row.OpenedBy {
		reason = EndSignedOut
	}
	if reason == "" {
		if dg, err := s.passkeysDigest(ctx, wsp, row.OpenedBy); err != nil || string(dg) != string(row.PasskeysDigest) {
			reason = EndConfirmationChanged
		}
	}
	return map[string]string{row.ID: reason}, nil
}

// narrowToNow keeps of the roles and scopes the opener had when the mode opened only those they still hold now: a
// person who lost an admin role no longer lends it to the mode's agent, and one who gained a role lends nothing new.
func (s *Service) narrowToNow(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, m *Mode) error {
	roles, err := q.ListUserRoles(ctx, string(wsp), m.OpenedBy)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	var names, perms []string
	for _, r := range roles {
		if r.Scope != "workspace" {
			continue // as authn: connection-scoped roles act through connection membership, not scopes
		}
		names = append(names, r.Name)
		perms = append(perms, r.Permissions...)
	}
	now := authn.ScopesFor(perms)
	m.Scopes = slices.DeleteFunc(m.Scopes, func(sc string) bool { return !slices.Contains(now, sc) })
	m.Roles = slices.DeleteFunc(m.Roles, func(r string) bool { return !slices.Contains(names, r) })
	return nil
}

func (s *Service) end(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, m Mode, reason string, by core.PrincipalID) error {
	now := s.now()
	n, err := q.SetupModeEnd(ctx, &now, &reason, string(wsp), m.ID)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if n == 0 {
		return nil
	}
	if err := s.finish(ctx, q, wsp, m.ChangeSet, StatusEnded, "", "", nil); err != nil {
		return err
	}
	unfinished, err := q.ChangeSetItemsUnfinished(ctx, string(problem.Internal), UnfinishedLog, string(wsp), m.ChangeSet)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return s.audit(ctx, q, wsp, "setup_mode.ended", map[string]any{"setup_mode": m.ID, "actor": string(by),
		"reason": reason, "agent": m.Agent.Principal, "change_set": m.ChangeSet, "unfinished": unfinished})
}

// Current answers the open mode after its checks, or nil; a mode that fails them is ended first, with its reason.
func (s *Service) Current(ctx context.Context, wsp core.WorkspaceID) (*Mode, error) {
	var out *Mode
	var ended *Mode
	ext, err := s.external(ctx, wsp)
	if err != nil {
		return nil, err
	}
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		row, err := q.SetupModeOpen(ctx, string(wsp))
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		m := modeView(row)
		if reason := s.check(ctx, q, wsp, m, ext); reason != "" {
			if err := s.end(ctx, q, wsp, m, reason, core.PrincipalID(m.OpenedBy)); err != nil {
				return err
			}
			ended = &m
			return nil
		}
		if err := s.narrowToNow(ctx, q, wsp, &m); err != nil {
			return err
		}
		out = &m
		return nil
	})
	if ended != nil {
		s.event(ctx, wsp, ended.OpenedBy, "setup_mode.ended", ended.ID)
	}
	return out, err
}

// Get answers a mode by id.
func (s *Service) Mode(ctx context.Context, wsp core.WorkspaceID, id string) (Mode, error) {
	var m Mode
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		row, err := q.SetupModeGet(ctx, string(wsp), id)
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "setup mode")
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		m = modeView(row)
		return nil
	})
	return m, err
}

// EndMode ends the open mode (reason ended). Ending only narrows, so the person or the mode's own agent may.
func (s *Service) EndMode(ctx context.Context, wsp core.WorkspaceID, by core.PrincipalID) (Mode, error) {
	var m Mode
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		row, err := q.SetupModeOpenForUpdate(ctx, string(wsp))
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "no setup mode is open")
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		m = modeView(row)
		if err := s.end(ctx, q, wsp, m, EndEnded, by); err != nil {
			return err
		}
		row, err = q.SetupModeGet(ctx, string(wsp), m.ID)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		m = modeView(row)
		return nil
	})
	if err != nil {
		return Mode{}, err
	}
	s.event(ctx, wsp, m.OpenedBy, "setup_mode.ended", m.ID)
	return m, nil
}

// ExtendMode sets the open mode's end to minutes from now, after a new touch from the opener's web session. A mode
// that fails its checks can't be extended: it is ended instead.
func (s *Service) ExtendMode(ctx context.Context, wsp core.WorkspaceID, by core.Principal, minutes int) (Mode, error) {
	if !slices.Contains(Lifetimes, minutes) {
		return Mode{}, kelso.New(problem.InvalidInput, "minutes: 15, 30 or 60")
	}
	var m Mode
	ext, err := s.external(ctx, wsp)
	if err != nil {
		return Mode{}, err
	}
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		row, err := q.SetupModeOpenForUpdate(ctx, string(wsp))
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "no setup mode is open")
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		m = modeView(row)
		if m.OpenedBy != string(by.ID) || by.WebSession == "" {
			return kelso.New(problem.InsufficientScope, "only the person who opened setup mode extends it, from their web session")
		}
		if reason := s.check(ctx, q, wsp, m, ext); reason != "" {
			if err := s.end(ctx, q, wsp, m, reason, by.ID); err != nil {
				return err
			}
			return kelso.New(problem.Conflict, "the setup mode ended ("+reason+")")
		}
		exp := s.now().Add(time.Duration(minutes) * time.Minute)
		if err := q.SetupModeExtend(ctx, exp, string(wsp), m.ID); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		m.ExpiresAt = exp
		return s.audit(ctx, q, wsp, "setup_mode.extended", map[string]any{"setup_mode": m.ID, "actor": string(by.ID),
			"minutes": minutes, "expires_at": exp})
	})
	return m, err
}

// BeginModeItem logs an admin change the mode's agent is about to make, before it runs, as pending: a change whose
// log can't be written is never made, nor one whose mode has ended since the request passed its check. before is the active policy
// version now (the set keeps the first one, for its rollback). It answers the item's index.
func (s *Service) BeginModeItem(ctx context.Context, wsp core.WorkspaceID, m Mode, it Item, before string) (int, error) {
	idx := 0
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		set, err := q.ChangeSetGetForUpdate(ctx, string(wsp), m.ChangeSet)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if set.Status != StatusOpen {
			// The mode ended after the request passed its check: its end has reported what was unfinished, and a
			// change logged now would be made with the mode's lent rights after it and stay pending, uncovered.
			return kelso.New(problem.Conflict, "the setup mode ended")
		}
		n, err := q.ChangeSetNextIdx(ctx, string(wsp), m.ChangeSet)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		now := s.now()
		idx = int(n)
		it.Index, it.Status, it.At = idx, ItemPending, &now
		if err := s.insertItem(ctx, q, wsp, m.ChangeSet, it); err != nil {
			return err
		}
		if before != "" {
			if err := q.ChangeSetSetPolicy(ctx, &before, nil, string(wsp), m.ChangeSet); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		if it.Diff.Loosens {
			if err := q.ChangeSetSetLoosens(ctx, string(wsp), m.ChangeSet); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		return nil
	})
	return idx, err
}

// FinishModeItem records that a logged change was made: what it made (ref) and its follow-up. Which policy version it left
// is in the policy log alone (modePolicy): the active one may be somebody else's by now.
func (s *Service) FinishModeItem(ctx context.Context, wsp core.WorkspaceID, m Mode, idx int, ref string, follow *FollowUp) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		v, err := s.load(ctx, q, wsp, m.ChangeSet, true)
		if err != nil {
			return err
		}
		now := s.now()
		if err := q.ChangeSetItemSet(ctx, store.ChangeSetItemSetParams{WorkspaceID: string(wsp), ChangeSetID: m.ChangeSet,
			Idx: int32(idx), Status: ItemApplied, Ref: ref, At: &now}); err != nil { // #nosec G115 -- an index of the set
			return kelso.Wrap(problem.Internal, err, "")
		}
		var fus []FollowUp
		if follow != nil {
			fus = append(v.FollowUps, *follow)
		}
		return s.finish(ctx, q, wsp, m.ChangeSet, "", "", "", fus)
	})
}

// UnfinishedLog is the problem detail of a setup-mode change whose log was begun and never finished: the request
// ran (or was running when the mode ended) and its completion wasn't recorded, so the change may have been made,
// and Undo all, which undoes only what the log records as made, doesn't cover it. The mode's end reports each such
// change with it (failed, never left pending), for the person to check and undo by hand.
const UnfinishedLog = "this change may have been made, but its log wasn't completed, so Undo all doesn't cover it: " +
	"check it and undo it by hand"

// HeldPrefix begins the problem detail of a change that the two-person rule held; the approval's id follows. Approved, it is
// made outside the set, which doesn't learn of it.
const HeldPrefix = "held for approval "

// DropModeItem removes a logged change that failed: it made nothing.
func (s *Service) DropModeItem(ctx context.Context, wsp core.WorkspaceID, m Mode, idx int) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.ChangeSetItemDelete(ctx, string(wsp), m.ChangeSet, int32(idx), UnfinishedLog); err != nil { // #nosec G115 -- an index of the set
			return kelso.Wrap(problem.Internal, err, "")
		}
		return nil
	})
}

// FinishUndo records Undo all's end: undone are the items it undid. The set is shown undone only when, with it locked,
// no item is still applied (a manual undo, one not asked for, or a setup-mode change that finished after the undo
// looked at the set), pending, unfinished (UnfinishedLog: it may have been made, and the person undoes it by hand), or held
// (HeldPrefix: it may be approved and in force).
func (s *Service) FinishUndo(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID, undone []int) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		v, err := s.load(ctx, q, wsp, id, true)
		if err != nil {
			return err
		}
		status := StatusUndone
		for _, it := range v.Items {
			if it.Status == ItemApplied || it.Status == ItemPending || it.ProblemDetail == UnfinishedLog || strings.HasPrefix(it.ProblemDetail, HeldPrefix) {
				status = ""
			}
		}
		if err := s.finish(ctx, q, wsp, id, status, "", "", nil); err != nil {
			return err
		}
		return s.audit(ctx, q, wsp, "change_set.undone", map[string]any{"change_set": id, "actor": string(by),
			"status": status, "undone": undone})
	})
}
