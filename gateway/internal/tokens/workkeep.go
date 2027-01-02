package tokens

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// How long kelso remembers the work of a managed workspace's users, and how many keys of one user (37 Which work session a token
// has). They are fixed: a smaller number forgets taint sooner than products are told, a larger one lets one user fill the disk.
const (
	// EndedSessionKeep is how long the row of an ended session stays, with its withheld values. Its work keeps the taint and mark.
	EndedSessionKeep = 7 * 24 * time.Hour
	// WorkKeyKeep is how long a key is remembered after its last request.
	WorkKeyKeep = 90 * 24 * time.Hour
	// MaxCleanWorkKeys and MaxTaintedWorkKeys are how many keys of one user are remembered whose sessions' rows are gone.
	MaxCleanWorkKeys   = 1000
	MaxTaintedWorkKeys = 100_000
	// workClearAfter is how long a key's sessions must have ended before the operator can have it forgotten: no call lives longer
	// (a question to an MCP tool's user waits 24 hours), and what one still reads would be lost with the key.
	workClearAfter = 25 * time.Hour

	workBatch = 1000 // rows of one transaction
)

// The audit events of work keys, in the workspace's log.
const (
	EventWorkKeysFull    = "work_keys.limit_reached" // from now on an unknown key of the user begins at the taint high
	EventWorkKeysFullEnd = "work_keys.limit_over"
	EventWorkCleared     = "work_keys.cleared" // by the operator
)

// WorkConfig wires a WorkKeeper. Store is required.
type WorkConfig struct {
	Store       *store.Store
	Audit       core.AuditLog
	Clock       core.Clock
	Log         *slog.Logger
	SessionIdle time.Duration // as Config; default 24 h
	// MaxClean and MaxTainted are smaller in tests; 0 is MaxCleanWorkKeys and MaxTaintedWorkKeys.
	MaxClean, MaxTainted int
}

// WorkKeeper forgets what the work of a managed workspace's users leaves behind: by time and number (Sweep), and when the operator
// says so.
type WorkKeeper struct{ cfg WorkConfig }

// NewWorkKeeper returns a WorkKeeper.
func NewWorkKeeper(c WorkConfig) (*WorkKeeper, error) {
	if c.Store == nil {
		return nil, errors.New("tokens: a WorkKeeper needs a store")
	}
	if c.Clock == nil {
		c.Clock = core.SystemClock{}
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.SessionIdle <= 0 {
		c.SessionIdle = 24 * time.Hour
	}
	if c.MaxClean <= 0 {
		c.MaxClean = MaxCleanWorkKeys
	}
	if c.MaxTainted <= 0 {
		c.MaxTainted = MaxTaintedWorkKeys
	}
	return &WorkKeeper{cfg: c}, nil
}

func seconds(d time.Duration) int32 { return int32(d / time.Second) } // #nosec G115 -- of the constants above

// manager returns the managing app of a workspace, "" for none.
func (k *WorkKeeper) manager(ctx context.Context, wsp core.WorkspaceID) (app core.AppID, err error) {
	err = k.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		side, err := q.GetManagedSide(ctx, string(wsp))
		app = core.AppID(side.Manager)
		return err
	})
	return app, err
}

// Sweep deletes the rows of sessions that ended long enough ago, whose taint and mark their work then keeps by itself, and forgets
// keys by their age and number, in many short transactions. It does nothing in a workspace that no app manages.
func (k *WorkKeeper) Sweep(ctx context.Context, wsp core.WorkspaceID) error {
	app, err := k.manager(ctx, wsp)
	if err != nil || app == "" {
		return err
	}
	for _, step := range []func(context.Context, core.WorkspaceID) (more bool, err error){k.dropLeft, k.dropSessions} {
		for more := true; more; {
			if more, err = step(ctx, wsp); err != nil {
				return err
			}
		}
	}
	var user, of string
	for {
		var page []store.WorkUsersToSweepRow
		if err := k.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
			page, err = q.WorkUsersToSweep(ctx, store.WorkUsersToSweepParams{WorkspaceID: string(wsp), AfterUser: user, AfterApp: of, Now: k.cfg.Clock.Now(),
				KeepS: seconds(WorkKeyKeep), Clean: int32(k.cfg.MaxClean), Tainted: int32(k.cfg.MaxTainted), Lim: workBatch}) // #nosec G115 -- small limits
			return err
		}); err != nil {
			return err
		}
		for _, p := range page {
			user, of = p.UserID, p.AppID
			for more := true; more; {
				if more, err = k.forget(ctx, wsp, user, of); err != nil {
					return err
				}
			}
		}
		if len(page) < workBatch {
			return nil
		}
	}
}

// dropLeft deletes the work of users who were removed. Nobody comes back under the same id.
func (k *WorkKeeper) dropLeft(ctx context.Context, wsp core.WorkspaceID) (more bool, err error) {
	err = k.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		n, err := q.DeleteWorkOfLeftUsers(ctx, string(wsp), workBatch)
		if more = n == workBatch; err != nil || more {
			return err
		}
		return q.DeleteLeftWorkUsers(ctx, string(wsp))
	})
	return more, err
}

// dropSessions deletes a batch of ended sessions. A session another one continues goes after that one, in a later batch.
func (k *WorkKeeper) dropSessions(ctx context.Context, wsp core.WorkspaceID) (more bool, err error) {
	err = k.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		ended := store.EndedWorkSessionsParams{WorkspaceID: string(wsp), Among: []string{}, Now: k.cfg.Clock.Now(), KeepS: seconds(EndedSessionKeep),
			IdleS: seconds(k.cfg.SessionIdle), Lim: workBatch}
		sessions, err := q.EndedWorkSessions(ctx, ended)
		if err != nil || len(sessions) == 0 {
			return err
		}
		if err := q.LockWorkOfSessions(ctx, string(wsp), sessions); err != nil {
			return err
		}
		if err := q.LockSessions(ctx, string(wsp), sessions); err != nil {
			return err
		}
		ended.Among = sessions // as they are now that nobody changes them
		if sessions, err = q.EndedWorkSessions(ctx, ended); err != nil || len(sessions) == 0 {
			return err
		}
		for _, do := range []func(context.Context, string, []string) error{q.KeepOwnSessionState, q.KeepAgentsSessionState, q.LeaveSessions, q.DeleteWithheldOfSessions} {
			if err := do(ctx, string(wsp), sessions); err != nil {
				return err
			}
		}
		_, err = q.DeleteSessions(ctx, string(wsp), sessions)
		more = err == nil
		return err
	})
	return more, err
}

// forget forgets a batch of one user's keys: those unused for too long, and those over the two limits. A key with taint that goes
// over the limit can't be told from one kelso never saw, so in the same transaction every unknown key begins to start at high.
func (k *WorkKeeper) forget(ctx context.Context, wsp core.WorkspaceID, user, app string) (more bool, err error) {
	began := false
	err = k.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		known, err := q.LockManagedWorkUser(ctx, string(wsp), user, app)
		if err != nil {
			return err
		}
		now := k.cfg.Clock.Now()
		old, err := q.ForgetOldWork(ctx, store.ForgetOldWorkParams{WorkspaceID: string(wsp), UserID: user, AppID: app, Now: now, KeepS: seconds(WorkKeyKeep), Lim: workBatch})
		if err != nil {
			return err
		}
		clean, err := q.ForgetCleanWork(ctx, store.ForgetCleanWorkParams{WorkspaceID: string(wsp), UserID: user, AppID: app, Most: int32(k.cfg.MaxClean), Lim: workBatch}) // #nosec G115 -- a small limit
		if err != nil {
			return err
		}
		tainted, err := q.ForgetTaintedWork(ctx, store.ForgetTaintedWorkParams{WorkspaceID: string(wsp), UserID: user, AppID: app, Most: int32(k.cfg.MaxTainted), Lim: workBatch}) // #nosec G115 -- a small limit
		if err != nil {
			return err
		}
		more = old == workBatch || clean == workBatch || tainted.N == workBatch
		if tainted.N > 0 {
			if err := q.UnknownWorkIsTainted(ctx, tainted.LastUsedAt.Add(WorkKeyKeep), string(wsp), user, app); err != nil {
				return err
			}
			if began = known.UnknownUntil == nil; began {
				return k.audit(ctx, q, wsp, EventWorkKeysFull, map[string]any{"user": user, "app": app, "limit": k.cfg.MaxTainted})
			}
			return nil
		}
		if over, err := q.EndUnknownWork(ctx, string(wsp), user, app, now); err != nil || over == 0 {
			return err
		}
		return k.audit(ctx, q, wsp, EventWorkKeysFullEnd, map[string]any{"user": user, "app": app})
	})
	if err == nil && began {
		k.cfg.Log.Error("a user of a managed workspace has more pieces of work with taint than kelso remembers, so each new one begins with the taint high: its agents ask before they write, and raw requests, GraphQL and MCP tools are refused; kelso-gateway admin managed-workspaces clear-work ends that",
			"workspace", string(wsp), "user", user, "app", app, "limit", k.cfg.MaxTainted)
	}
	return more, err
}

func (k *WorkKeeper) audit(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, event string, fields map[string]any) error {
	if k.cfg.Audit == nil {
		return nil
	}
	return k.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth, Event: event, Time: k.cfg.Clock.Now(), Fields: fields})
}

// User finds a managing app's user who is there, by kelso's id or by the app's name for them.
func (k *WorkKeeper) User(ctx context.Context, wsp core.WorkspaceID, user string) (id core.UserID, err error) {
	err = k.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		get := q.TeamExternalUser
		if ids.Check(ids.PrefixUser, user) == nil {
			get = q.GetUser
		}
		row, err := get(ctx, string(wsp), user)
		if store.IsNotFound(err) || err == nil && row.Status == "left" {
			return kelso.New(problem.NotFound, "the workspace has no such user")
		}
		id = core.UserID(row.ID)
		return err
	})
	return id, err
}

// lockUserWork locks a user's work, also when the app never got a token for anybody in this workspace.
func lockUserWork(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, app core.AppID) error {
	if err := q.EnsureManagedApp(ctx, string(wsp), string(app)); err != nil {
		return err
	}
	_, err := q.LockManagedWorkUser(ctx, string(wsp), string(user), string(app))
	return err
}

// Forgotten says what an operator's order left of a user's keys.
type Forgotten struct{ Keys, Left int64 }

// ForgetKeys forgets a user's keys whose sessions ended more than workClearAfter ago, those with taint too, and lets unknown keys
// begin clean again. A key that is used again is new, and its app is told so. The work without a key stays as it is: no answer
// would tell its app.
func (k *WorkKeeper) ForgetKeys(ctx context.Context, wsp core.WorkspaceID, user core.UserID) (out Forgotten, err error) {
	app, err := k.manager(ctx, wsp)
	if err != nil || app == "" {
		return out, err
	}
	for more := true; more; {
		if err := k.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			if err := lockUserWork(ctx, q, wsp, user, app); err != nil {
				return err
			}
			n, err := q.ForgetEndedWork(ctx, store.ForgetEndedWorkParams{WorkspaceID: string(wsp), UserID: string(user), AppID: string(app),
				IdleS: seconds(k.cfg.SessionIdle), Now: k.cfg.Clock.Now(), MarginS: seconds(workClearAfter), Lim: workBatch})
			if err != nil {
				return err
			}
			out.Keys += n
			if more = n == workBatch; more {
				return nil
			}
			// Last: while keys are still being forgotten, one of them that comes back begins at high.
			ended, err := q.EndUnknownWorkNow(ctx, string(wsp), string(user), string(app))
			if err != nil {
				return err
			}
			if out.Left, err = q.CountWork(ctx, string(wsp), string(user), string(app)); err != nil {
				return err
			}
			return k.audit(ctx, q, wsp, EventWorkCleared, map[string]any{"user": string(user), "app": string(app), "what": "keys", "keys": out.Keys,
				"left": out.Left, "unknown_keys_clean": ended > 0, "via": "host"})
		}); err != nil {
			return out, err
		}
	}
	return out, nil
}

// ClearShared ends the session that a user's own tokens of an automated app share, and starts a clean one. The old one's tokens and
// waiting approvals end with it, and what a call that began in it still reads raises the new one. Taint that agents took from
// it stays with their keys. It returns false if there was nothing to clear.
func (k *WorkKeeper) ClearShared(ctx context.Context, wsp core.WorkspaceID, user core.UserID) (cleared bool, err error) {
	app, err := k.manager(ctx, wsp)
	if err != nil || app == "" {
		return false, err
	}
	err = k.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := lockUserWork(ctx, q, wsp, user, app); err != nil {
			return err
		}
		now := k.cfg.Clock.Now()
		work, err := q.LockManagedWork(ctx, store.LockManagedWorkParams{WorkspaceID: string(wsp), UserID: string(user), AppID: string(app), WorkKey: noWork,
			Begins: string(core.TaintNone), Now: now})
		if err != nil {
			return err
		}
		taint, mark := core.Taint(work.OwnTaint), work.OwnConf
		var old store.WorkSession
		if work.OwnSession != nil {
			if old, err = q.LockWorkSession(ctx, string(wsp), *work.OwnSession); err != nil {
				return err
			}
			taint, mark = maxTaint(taint, core.Taint(old.Taint)), maxConf(mark, old.ConfMax)
		}
		if cleared = taint != core.TaintNone || mark != "public"; !cleared {
			return nil
		}
		if err := q.ClearOwnWork(ctx, string(wsp), string(user), string(app)); err != nil {
			return err
		}
		next := ""
		if old.ID != "" {
			if _, err := q.CloseWorkSession(ctx, &now, string(wsp), old.ID); err != nil && !store.IsNotFound(err) { // not found: closed already
				return err
			}
			ws, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: ids.New(ids.PrefixSession), RootPrincipalID: string(user),
				CreatorPrincipalID: strPtr(string(user)), Taint: string(core.TaintNone), ConfMax: "public", CreatedAt: now, ExpiresAt: now.Add(7 * 24 * time.Hour)})
			if err != nil {
				return err
			}
			if n, err := q.ContinueManagedWorkSession(ctx, ws.ID, string(wsp), old.ID); err != nil || n != 1 {
				return errors.Join(err, kelso.New(problem.Internal, "the session has gone on already"))
			}
			if err := q.SetManagedOwnSession(ctx, store.SetManagedOwnSessionParams{SessionID: ws.ID, WorkspaceID: string(wsp), UserID: string(user), AppID: string(app), WorkKey: noWork}); err != nil {
				return err
			}
			next = ws.ID
		}
		return k.audit(ctx, q, wsp, EventWorkCleared, map[string]any{"user": string(user), "app": string(app), "what": "shared", "taint": string(taint), "conf_max": mark,
			"session": old.ID, "next": next, "via": "host"})
	})
	return cleared, err
}
