package managed

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Audit events about a managed workspace, in the home workspace's log. They name it by kelso's id alone: external_id may say
// something about a person, and nothing of it is kept once the workspace is deleted.
const (
	EventWorkspaceCreated = "managed_workspace.created"        // app, workspace, policy, with_kid
	EventPolicyChanged    = "managed_workspace.policy_changed" // app, workspace, policy, before, with_kid
	EventWorkspaceReady   = "managed_workspace.ready"          // app, workspace, pool: the broker pool that has its store
)

const (
	// creationDelayed is how long a workspace may take before its answer says so.
	creationDelayed = 10 * time.Minute
	// settleAfter is how long a change is left to the request that made it before Round takes it up.
	settleAfter = 30 * time.Second
	// settlePause is the longest pause of one that keeps failing, settleTime how long one try may take.
	settlePause = time.Hour
	settleTime  = 20 * time.Second
	settleBatch = 100
	// maxWorkspacePage is the longest page of a list.
	maxWorkspacePage = 200
)

// StateSuspended is the state of an active workspace that the app or the operator suspended.
const StateSuspended = "suspended"

var externalID = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._~:|-]{0,127}$`)

// Workspace is a managed workspace as its app sees it (37 Lifecycle).
type Workspace struct {
	ID              core.WorkspaceID
	App             core.AppID
	ExternalID      string // the app's own name for it, "" once it is deleted
	State           string
	SuspendedBy     string // by_app or by_operator, also when both did
	DeletedBy       string
	RestorableUntil *time.Time // while it is in deletion and can be restored
	RowsRemoved     *time.Time // once it is deleted
	LogStays        time.Time  // once it is deleted: until when its audit log is kept, which can be after the rows went
	// Of a deletion, once it is known: what became of the credentials (destroyed, not_confirmed or none), when everybody who held
	// some had said that they are gone, and what services still act on by themselves.
	ServiceAccess   []core.ServiceAccess
	Credentials     string
	CredentialsGone *time.Time
	Scheduled       core.ScheduledLeft
	Delayed         bool // it is taking longer than it should to become ready
	Created         time.Time
	Policy          Loosest  // the permissions as the app set them
	Store           *Store   // for the operator alone; nil when no broker pool was asked for one
	Job             *JobWait // for the operator alone; counts only once the store is there
}

// Store is where a workspace's credentials are: the broker pool that has its store, or is to make it.
type Store struct {
	Pool          core.BrokerID
	State         string // wanted, active, removing or removed
	PoolRevoked   bool
	PoolConnected *time.Time // when the pool last connected
	// Revoked and Unknown are of the workspace's broker that an active store is: it was revoked, or the workspace has none yet.
	Revoked, Unknown bool
	broker           core.BrokerID
}

// JobWait is a background job that a workspace with a store still waits for.
type JobWait struct {
	Name     string
	Since    time.Time
	Failures int // in a row
}

// Waits says for the operator what keeps a workspace from becoming active, "" for one that isn't being created or that nothing keeps.
func (w Workspace) Waits() string {
	s := w.Store
	switch {
	case w.State != "creating":
		return ""
	case s == nil:
		return "no broker pool was asked for its store yet; one has to be paired and approved (admin broker-pools list)"
	case s.PoolRevoked:
		return fmt.Sprintf("broker pool %s was revoked", s.Pool)
	case s.State == "wanted" && s.PoolConnected == nil:
		return fmt.Sprintf("broker pool %s has to make its store, and has never connected", s.Pool)
	case s.State == "wanted":
		return fmt.Sprintf("broker pool %s has to make its store; it last connected at %s", s.Pool, s.PoolConnected.UTC().Format(time.RFC3339))
	case s.State != "active":
		return fmt.Sprintf("its store at broker pool %s is being removed", s.Pool)
	case s.Revoked:
		return fmt.Sprintf("its store at broker pool %s was revoked; it has to be removed before the workspace can have another one, which deleting the workspace does", s.Pool)
	case s.Unknown:
		return fmt.Sprintf("its store at broker pool %s isn't fully enrolled; the pool offers it again when it connects", s.Pool)
	case w.Job == nil:
		return ""
	case w.Job.Failures > 0:
		return fmt.Sprintf("background job %q has failed for it %d times in a row, and is waited for since %s; the gateway's log says why", w.Job.Name, w.Job.Failures, w.Job.Since.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("background job %q has done no round for it yet, and is waited for since %s", w.Job.Name, w.Job.Since.UTC().Format(time.RFC3339))
}

// Stores sees to it that a workspace gets a store in a broker pool, and says whether it has one (*tunnelhub.Hub).
type Stores interface {
	ProvideStore(ctx context.Context, wsp core.WorkspaceID) (ready bool, err error)
}

// Background says whether the background work of a workspace runs (*jobs.Runner): if not, with a *jobs.NotReady.
type Background interface {
	Ready(wsp core.WorkspaceID) error
}

// Choice is what an app says of the four permissions. Empty ones are left out; Shortcut sets those.
type Choice struct {
	Shortcut string
	Loosest
}

// Policies puts the four permissions into a workspace's own policy (policy.Store).
type Policies interface {
	SetCategories(ctx context.Context, wsp core.WorkspaceID, by core.PrincipalID, to policy.CategoryPermissions,
		follow func(ctx context.Context, q *store.Queries) error) error
}

// Workspaces makes managed workspaces for their apps, keeps their policy, and suspends and deletes them.
type Workspaces struct {
	r         *Registry
	st        *store.Store
	provision store.Provision
	policies  Policies
	removals  Removals
	people    People
	conns     Connections
	stores    Stores
	jobs      Background
}

// NewWorkspaces returns the workspaces of r's apps. provision gives a new one its keys.
func NewWorkspaces(r *Registry, st *store.Store, provision store.Provision, policies Policies, removals Removals) *Workspaces {
	return &Workspaces{r: r, st: st, provision: provision, policies: policies, removals: removals}
}

// UsePeople gives w what keeps its users (*team.Service), which is made after it. Without it no user is added or removed.
func (w *Workspaces) UsePeople(p People) { w.people = p }

// UseStores gives w what gets a store for each workspace, and what knows its background jobs: a workspace becomes active once both are
// there. They are made after w. Without them it stays creating.
func (w *Workspaces) UseStores(s Stores, b Background) { w.stores, w.jobs = s, b }

// as runs fn for the calling app with the live check in the same transaction, and answers the history it was read from.
func (w *Workspaces) as(ctx context.Context, by core.ManagingCaller,
	fn func(q *identitydb.Queries, history string, now time.Time) (*core.AuditEntry, error)) (history string, err error) {
	err = w.r.txIn(ctx, w.r.lineOf(by.App), func(q *identitydb.Queries, now time.Time) (e *core.AuditEntry, err error) {
		var refused error
		if history, refused, err = standing(ctx, q, by.App, by.Kid); err != nil || refused != nil {
			return nil, errors.Join(refused, err)
		}
		return fn(q, history, now)
	})
	return history, err
}

func entry(event string, by core.ManagingCaller, wsp core.WorkspaceID, fields map[string]any) *core.AuditEntry {
	fields["app"], fields["workspace"], fields["via"], fields["with_kid"] = string(by.App), string(wsp), "app", by.Kid
	return &core.AuditEntry{Event: event, Fields: fields}
}

// Create makes a workspace for the app's customer external, or answers the one the app has for them as it is. The answer
// doesn't wait for a workspace that can't be finished now: Round goes on.
func (w *Workspaces) Create(ctx context.Context, by core.ManagingCaller, external string, c Choice) (out Workspace, created bool, history string, err error) {
	if !externalID.MatchString(external) {
		return out, false, "", kelso.New(problem.InvalidInput, "external_id")
	}
	var unsettled bool
	history, err = w.as(ctx, by, func(q *identitydb.Queries, _ string, now time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagedWorkspaceByExternalID(ctx, string(by.App), external)
		if err == nil {
			out, unsettled = workspaceOf(row, now), row.UnsettledSince != nil
			return nil, nil
		} else if !store.IsNotFound(err) {
			return nil, err
		}
		loosest, err := loosestOf(ctx, q, by.App)
		if err != nil {
			return nil, err
		}
		p, err := c.over(defaultPolicy(loosest), loosest)
		if err != nil {
			return nil, err
		}
		id := core.WorkspaceID(ids.New(ids.PrefixWorkspace))
		n, err := q.InsertManagedWorkspace(ctx, identitydb.InsertManagedWorkspaceParams{WorkspaceID: string(id), AppID: string(by.App),
			ExternalID: external, Now: now, NextSettle: firstTry(now), Read: string(p.Read), Write: string(p.Write), Outward: string(p.Outward), HighRisk: string(p.HighRisk)})
		if err != nil {
			return nil, err
		}
		// Another request made it since the first look: this one waited for it at the index.
		if row, err = q.GetManagedWorkspaceByExternalID(ctx, string(by.App), external); err != nil {
			return nil, err
		}
		out, unsettled, created = workspaceOf(row, now), true, n > 0
		if !created {
			return nil, nil
		}
		return entry(EventWorkspaceCreated, by, id, map[string]any{"policy": p}), nil
	})
	if err != nil {
		return Workspace{}, false, "", err
	}
	if unsettled {
		if err := w.finish(ctx, out.ID); err != nil {
			w.r.cfg.Log.WarnContext(ctx, "managed workspace: not finished yet; tried again later", "workspace", out.ID, "err", err)
		}
	}
	return out, created, history, nil
}

// Get answers one workspace of the app, in every state.
func (w *Workspaces) Get(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (out Workspace, history string, err error) {
	history, err = w.as(ctx, by, func(q *identitydb.Queries, history string, now time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagedWorkspace(ctx, string(id), string(by.App))
		if err != nil {
			return nil, unknown(err, history)
		}
		out = workspaceOf(row, now)
		return nil, removed(ctx, q, &out)
	})
	return out, history, err
}

// Filter narrows a list of workspaces. After is the last one of the page before.
type Filter struct {
	ExternalID string
	State      string
	After      core.WorkspaceID
	Limit      int
}

// List answers the app's workspaces, oldest first, and whether there are more.
func (w *Workspaces) List(ctx context.Context, by core.ManagingCaller, f Filter) (out []Workspace, more bool, history string, err error) {
	if f.Limit <= 0 || f.Limit > maxWorkspacePage {
		f.Limit = maxWorkspacePage
	}
	history, err = w.as(ctx, by, func(q *identitydb.Queries, _ string, now time.Time) (*core.AuditEntry, error) {
		rows, err := q.ListManagedWorkspaces(ctx, identitydb.ListManagedWorkspacesParams{AppID: string(by.App), ExternalID: f.ExternalID,
			State: f.State, After: string(f.After), Lim: int32(f.Limit) + 1}) //nolint:gosec // G115: at most maxWorkspacePage
		if err != nil {
			return nil, err
		}
		if more = len(rows) > f.Limit; more {
			rows = rows[:f.Limit]
		}
		for _, r := range rows {
			out = append(out, workspaceOf(r, now))
		}
		at := make([]*Workspace, len(out))
		for i := range out {
			at[i] = &out[i]
		}
		return nil, removed(ctx, q, at...)
	})
	return out, more, history, err
}

// SetPolicy changes the permissions that c names, and no other. An error after the app's choice is recorded doesn't take it
// back: Round carries it out, and the same request can be sent again.
func (w *Workspaces) SetPolicy(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, c Choice) (out Workspace, history string, err error) {
	var unsettled bool
	history, err = w.as(ctx, by, func(q *identitydb.Queries, history string, now time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagedWorkspaceForUpdate(ctx, string(id), string(by.App))
		if err != nil {
			return nil, unknown(err, history)
		}
		if err := changeable(row, history, now); err != nil {
			return nil, err
		}
		loosest, err := loosestOf(ctx, q, by.App)
		if err != nil {
			return nil, err
		}
		was := policyOf(row)
		p, err := c.over(was, loosest)
		if err != nil {
			return nil, err
		}
		if p == was {
			out, unsettled = workspaceOf(row, now), row.UnsettledSince != nil
			return nil, nil
		}
		if row, err = q.SetManagedPolicy(ctx, identitydb.SetManagedPolicyParams{WorkspaceID: string(id), Now: now, NextSettle: firstTry(now), Read: string(p.Read),
			Write: string(p.Write), Outward: string(p.Outward), HighRisk: string(p.HighRisk)}); err != nil {
			return nil, err
		}
		out, unsettled = workspaceOf(row, now), true
		return entry(EventPolicyChanged, by, id, map[string]any{"policy": p, "before": was}), nil
	})
	if err != nil {
		return Workspace{}, "", err
	}
	if unsettled {
		if err := w.settle(ctx, id); err != nil {
			return Workspace{}, "", err
		}
	}
	return out, history, nil
}

// changeable refuses a change of a workspace that is being deleted or is gone.
func changeable(row identitydb.ManagedWorkspace, history string, now time.Time) error {
	switch row.State {
	case "deleting":
		return &kelso.Error{Code: problem.WorkspaceDeleting, Detail: *row.DeletedBy, Final: row.RestorableUntil == nil || !now.Before(*row.RestorableUntil)}
	case "deleted":
		return &kelso.Error{Code: problem.WorkspaceDeleted, History: history}
	}
	return nil
}

// unknown is the refusal for a workspace that the app doesn't have, whether or not there is one.
func unknown(err error, history string) error {
	if store.IsNotFound(err) {
		return &kelso.Error{Code: problem.WorkspaceUnknown, History: history}
	}
	return err
}

func loosestOf(ctx context.Context, q *identitydb.Queries, app core.AppID) (Loosest, error) {
	a, err := q.GetManagingApp(ctx, string(app))
	return Loosest{Read: core.Outcome(a.LoosestRead), Write: core.Outcome(a.LoosestWrite), Outward: core.Outcome(a.LoosestOutward),
		HighRisk: core.Outcome(a.LoosestHighRisk)}, err
}

func policyOf(r identitydb.ManagedWorkspace) Loosest {
	return Loosest{Read: core.Outcome(r.PolicyRead), Write: core.Outcome(r.PolicyWrite), Outward: core.Outcome(r.PolicyOutward),
		HighRisk: core.Outcome(r.PolicyHighRisk)}
}

func workspaceOf(r identitydb.ManagedWorkspace, now time.Time) Workspace {
	w := Workspace{ID: core.WorkspaceID(r.WorkspaceID), App: core.AppID(r.AppID), State: r.State, Created: r.CreatedAt,
		Policy: policyOf(r), Delayed: r.State == "creating" && now.Sub(r.CreatedAt) > creationDelayed}
	if r.ExternalID != nil {
		w.ExternalID = *r.ExternalID
	}
	if r.WaitsForJob != nil {
		w.Job = &JobWait{Name: *r.WaitsForJob, Since: *r.JobWaitsSince, Failures: int(r.JobFailures)}
	}
	if r.DeletedBy != nil {
		w.DeletedBy = *r.DeletedBy
	}
	if r.RestorableUntil != nil && now.Before(*r.RestorableUntil) {
		w.RestorableUntil = r.RestorableUntil
	}
	switch {
	case r.State != "active":
	case r.SuspendedByOperator:
		w.State, w.SuspendedBy = StateSuspended, "by_operator"
	case r.SuspendedByApp:
		w.State, w.SuspendedBy = StateSuspended, "by_app"
	}
	return w
}

// each calls fn with every permission's name and its place in each of ls.
func each(fn func(name string, at []*core.Outcome) error, ls ...*Loosest) error {
	for i, name := range []string{"read", "write", "outward", "high_risk"} {
		at := make([]*core.Outcome, len(ls))
		for n, l := range ls {
			at[n] = []*core.Outcome{&l.Read, &l.Write, &l.Outward, &l.HighRisk}[i]
		}
		if err := fn(name, at); err != nil {
			return err
		}
	}
	return nil
}

func shortcut(name string) (Loosest, bool) {
	p, ok := policy.ShortcutPermissions(name)
	if !ok {
		return Loosest{}, false
	}
	return Loosest(p.CategoryPermissions), true
}

// defaultPolicy is what an app leaves out for a new workspace: the default shortcut, or the ceiling where that is stricter.
func defaultPolicy(ceiling Loosest) Loosest {
	out, _ := shortcut(policy.DefaultShortcut)
	_ = each(func(_ string, at []*core.Outcome) error {
		if strictness(*at[1]) > strictness(*at[0]) {
			*at[0] = *at[1]
		}
		return nil
	}, &out, &ceiling)
	return out
}

// over puts what c names over base. A value looser than the ceiling is refused; one that stays from base isn't c's.
func (c Choice) over(base, ceiling Loosest) (Loosest, error) {
	var by Loosest
	if c.Shortcut != "" {
		var ok bool
		if by, ok = shortcut(c.Shortcut); !ok {
			return base, kelso.New(problem.InvalidInput, "policy.shortcut")
		}
	}
	err := each(func(name string, at []*core.Outcome) error {
		own, short, out, limit := *at[0], *at[1], at[2], *at[3]
		if own == "" {
			own = short
		}
		switch {
		case own == "":
			return nil
		case strictness(own) < 0:
			return kelso.New(problem.InvalidInput, "policy."+name)
		case strictness(own) < strictness(limit):
			return kelso.New(problem.CeilingDenied, name)
		}
		*out = own
		return nil
	}, &c.Loosest, &by, &base, &ceiling)
	return base, err
}

// errFollowsLater ends the transaction of a writer that comes with an older choice than the workspace's policy follows.
var errFollowsLater = errors.New("managed: the policy follows a later choice")

// settle brings the workspace's own side to what the identity side says: it exists, is run by the app, and its policy has the
// app's permissions. Every step can be repeated, and be done by two at once.
func (w *Workspaces) settle(ctx context.Context, id core.WorkspaceID) error {
	for range 5 { // again while the app chooses anew
		var row identitydb.ManagedWorkspace
		err := w.r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) (err error) {
			row, err = q.GetUnsettledWorkspace(ctx, string(id))
			return err
		})
		if store.IsNotFound(err) {
			return nil
		} else if err != nil {
			return fmt.Errorf("managed: settle: %w", err)
		}
		if err := w.make(ctx, id, row.AppID); err != nil {
			return err
		}
		err = w.policies.SetCategories(ctx, id, core.PrincipalID(row.AppID), policy.CategoryPermissions(policyOf(row)),
			func(ctx context.Context, q *store.Queries) error {
				n, err := q.FollowManagedPolicy(ctx, row.PolicySeq, string(id))
				if err == nil && n == 0 {
					err = errFollowsLater
				}
				return err
			})
		if err != nil && !errors.Is(err, errFollowsLater) {
			return fmt.Errorf("managed: policy: %w", err)
		}
		var settled int64
		if err := w.r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) (err error) {
			settled, err = q.SettleManagedWorkspace(ctx, string(id), row.PolicySeq)
			return err
		}); err != nil {
			return fmt.Errorf("managed: settle: %w", err)
		}
		if settled > 0 {
			return nil
		}
	}
	return core.CheckUnavailable(errors.New("managed: the policy changes too often to be carried out"))
}

// StoreEnrolled makes an unfinished creation due again after both store records commit, and reports whether it needs activation.
// A previous activation check may have postponed it while the workspace-side broker record was still being written.
func (w *Workspaces) StoreEnrolled(ctx context.Context, id core.WorkspaceID) (due bool, err error) {
	err = w.r.cfg.Identity.WithIdentityFor(ctx, id, func(q *identitydb.Queries) error {
		row, err := q.GetUnsettledWorkspace(ctx, string(id))
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if row.State != "creating" {
			return nil
		}
		due = true
		return q.FinishCreatingNow(ctx, w.r.now(), string(id))
	})
	return due, err
}

// finish settles a workspace, and makes one that is being created active once it has its store and its background jobs run.
func (w *Workspaces) finish(ctx context.Context, id core.WorkspaceID) error {
	if err := w.settle(ctx, id); err != nil || w.stores == nil {
		return err
	}
	var row identitydb.ManagedWorkspace
	err := w.r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) (err error) {
		row, err = q.GetUnsettledWorkspace(ctx, string(id))
		return err
	})
	if store.IsNotFound(err) || err == nil && row.State != "creating" {
		return nil
	} else if err != nil {
		return fmt.Errorf("managed: finish: %w", err)
	}
	ready, err := w.stores.ProvideStore(ctx, id)
	if err != nil {
		return fmt.Errorf("managed: store: %w", err)
	}
	if !ready {
		return w.overdue(ctx, row)
	}
	if err := w.jobs.Ready(id); err != nil {
		var j *jobs.NotReady
		if !errors.As(err, &j) {
			return fmt.Errorf("managed: finish: %w", err)
		}
		n := int32(min(j.Failures, math.MaxInt32)) //nolint:gosec // G115: bounded
		if err := w.r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) error {
			return q.CreationWaitsForJob(ctx, identitydb.CreationWaitsForJobParams{Job: j.Job, Since: j.Since, Failures: n, Now: w.r.now(), WorkspaceID: string(id)})
		}); err != nil {
			return fmt.Errorf("managed: finish: %w", err)
		}
		row.WaitsForJob, row.JobWaitsSince, row.JobFailures = &j.Job, &j.Since, n
		return w.overdue(ctx, row)
	}
	var active bool
	if err := w.r.txIn(ctx, w.r.lineOf(core.AppID(row.AppID)), func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
		pool, err := q.ActivateManagedWorkspace(ctx, now, string(id))
		if active = len(pool) == 1; err != nil || !active {
			return nil, err
		}
		return &core.AuditEntry{Event: EventWorkspaceReady, Fields: map[string]any{"app": row.AppID, "workspace": string(id), "pool": pool[0], "via": "kelso"}}, nil
	}); err != nil || !active {
		return err
	}
	return w.settle(ctx, id)
}

// overdue is the error for a workspace that has waited too long.
func (w *Workspaces) overdue(ctx context.Context, row identitydb.ManagedWorkspace) error {
	out := workspaceOf(row, w.r.now())
	if !out.Delayed {
		return nil
	}
	if err := w.r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) error { return storesOf(ctx, q, &out) }); err != nil {
		return fmt.Errorf("managed: finish: %w", err)
	}
	if why := out.Waits(); why != "" {
		return errors.New("managed: " + why)
	}
	return nil // made since
}

// storesOf fills in where the workspaces' stores are.
func storesOf(ctx context.Context, q *identitydb.Queries, ws ...*Workspace) error {
	by := make(map[string]*Workspace, len(ws))
	ids := make([]string, len(ws))
	for i, w := range ws {
		ids[i], by[string(w.ID)] = string(w.ID), w
	}
	rows, err := q.StoresOfManaged(ctx, ids)
	for _, r := range rows {
		by[r.WorkspaceID].Store = &Store{Pool: core.BrokerID(r.PoolID), State: r.State, PoolRevoked: r.PoolStatus == "revoked", PoolConnected: r.ConnectedAt,
			broker: core.BrokerID(r.BrokerID)}
	}
	return err
}

// make makes the workspace unless it is there.
func (w *Workspaces) make(ctx context.Context, id core.WorkspaceID, app string) error {
	there, err := w.st.WorkspaceExists(ctx, id)
	if err != nil || there {
		return err
	}
	_, err = w.st.CreateWorkspace(ctx, w.r.cfg.Identity, store.WorkspaceParams{ID: id, Name: string(id), // it has no name of its own
		Provision: func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
			if err := q.InsertWorkspaceManager(ctx, string(wsp), app); err != nil {
				return err
			}
			return w.provision(ctx, q, wsp)
		}})
	if store.IsUniqueViolation(err) { // made by another request or gateway meanwhile
		if there, eerr := w.st.WorkspaceExists(ctx, id); eerr == nil && there {
			return nil
		}
	}
	return err
}

// firstTry is when Round takes up what a request at now leaves unfinished.
func firstTry(now time.Time) *time.Time {
	at := now.Add(settleAfter)
	return &at
}

// due are the workspaces whose next try has come, the longest due first.
func (w *Workspaces) due(ctx context.Context, most int32) (list []identitydb.ListUnsettledWorkspacesRow, err error) {
	now := w.r.now()
	err = w.r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) error {
		list, err = q.ListUnsettledWorkspaces(ctx, &now, most)
		return err
	})
	return list, err
}

// Waiting reports whether something is due for Round.
func (w *Workspaces) Waiting(ctx context.Context) (bool, error) {
	list, err := w.due(ctx, 1)
	return len(list) > 0, err
}

// Round finishes what requests left unfinished. One workspace that can't be finished doesn't keep the others: before each
// try its next one is put off, for longer each time, so it goes behind them also when the try hangs or the gateway dies.
func (w *Workspaces) Round(ctx context.Context) error {
	list, err := w.due(ctx, settleBatch)
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range list {
		if ctx.Err() != nil { // the rest is still due
			break
		}
		if err := w.retry(ctx, d); err != nil {
			errs = append(errs, fmt.Errorf("%s, unfinished since %s: %w", d.WorkspaceID, d.UnsettledSince.UTC().Format(time.RFC3339), err))
		}
	}
	return errors.Join(errs...)
}

func (w *Workspaces) retry(ctx context.Context, d identitydb.ListUnsettledWorkspacesRow) error {
	next := w.r.now().Add(min(settleAfter<<min(d.SettleTries+1, 10), settlePause))
	var mine int64
	if err := w.r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) (err error) {
		mine, err = q.PostponeSettling(ctx, &next, d.WorkspaceID, d.NextSettle)
		return err
	}); err != nil || mine == 0 {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, settleTime)
	defer cancel()
	return w.finish(ctx, core.WorkspaceID(d.WorkspaceID))
}
