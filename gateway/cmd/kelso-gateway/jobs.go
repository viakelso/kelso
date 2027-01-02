package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/browsers"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// The jobs something other than an audit entry wakes, by name.
const (
	logJob      = "audit log"
	notifyJob   = "notifications"
	leftJob     = "interrupted calls"
	statesJob   = "connection states"
	eventsJob   = "event queues"
	keptJob     = "kept items"
	ordersJob   = "orders to destroy"
	deletionJob = "workspace deletion"
	watchJob    = "watches"
	accountsJob = "unreachable accounts"
	// managedJob finishes the managed workspaces whose creation or change of policy broke off, or that wait for their store.
	managedJob  = "managed workspaces"
	browsersJob = "browser sessions"
	connectJob  = "connect sessions"
	workJob     = "work sessions" // the ended sessions and the work keys of managed workspaces
)

// logRounds is the audit log's job (12 Write path). An entry this process commits gets its number within the sequence
// interval, because it wakes the job; any other one within about logSearch.
func logRounds(l *audit.Log) jobs.Job {
	const logSearch = 5 * time.Second
	return jobs.Job{Name: logJob, Run: l.Round, Active: true, Delay: audit.DefaultSequenceInterval, Find: l.Waiting, FindEvery: logSearch,
		Limit: 8, MaxPause: 10 * time.Second} // short: the log's readiness check fails after 30 s
}

// searchEvery is how often a gateway looks for what another one left: a notification it didn't send, an execution it
// didn't finish.
const searchEvery = 15 * time.Second

// dues names the columns whose earliest value makes a job due (store.NextDue), with what the job's rule adds to them.
type dues map[string]time.Duration

// backgroundJobs is all the work the gateway does for each workspace without being asked (16 Background work). Every job
// runs soon after something happened in the workspace, when a time of its dues comes, and about once an hour. One that
// uses the workspace asks g.mayUse first: notifications here, sources, watches and kept items in their services, which
// also clean up. The list is made before the services are: a job looks up its own when it runs.
func (g *gateway) backgroundJobs(l *audit.Log) []jobs.Job {
	const (
		mcpUsageDays = 35 // how long the calls to servers with a daily limit are kept (09 A daily limit)

		sweep = time.Minute
		slow  = 5 * time.Minute // for a job that waits for brokers or services, or has much to do
	)
	local := func(name string, delay time.Duration, due dues, run func(ctx context.Context, wsp core.WorkspaceID) error) jobs.Job {
		return jobs.Job{Name: name, Active: true, Delay: delay, Limit: 1, Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
			if err := run(ctx, wsp); err != nil {
				return 0, err
			}
			return g.nextDue(ctx, wsp, due)
		}}
	}
	finding := func(j jobs.Job, find func(context.Context, []core.WorkspaceID) ([]core.WorkspaceID, error)) jobs.Job {
		j.Find, j.FindEvery = find, searchEvery
		return j
	}
	remote := func(j jobs.Job) jobs.Job { j.Limit, j.Timeout = 4, slow; return j }
	var ensured sync.Map // the workspaces whose keys were completed since the start
	var pruned sync.Map  // by workspace, the cut-off its log was last pruned to: searching it again would find nothing
	all := []jobs.Job{
		{Name: connectJob, Active: true, Delay: time.Second, Limit: 2, Timeout: time.Minute, MaxPause: 15 * time.Second,
			Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
				if err := g.connect.Round(ctx, wsp); err != nil {
					return 0, err
				}
				return g.connect.Next(ctx, wsp)
			}},
		logRounds(l),
		{Name: watchJob, Active: true, Delay: events.EnforceInterval, MaxPause: events.EnforceInterval, Limit: 2, Timeout: slow,
			Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
				retry, err := g.watches.Round(ctx, wsp)
				if err != nil {
					return 0, err
				}
				if err := g.tokens.RecordUses(ctx, wsp); err != nil {
					return 0, err
				}
				due, err := g.nextDue(ctx, wsp, dues{"sources.failing_since": events.SourceFailingGrace, "token_families.end": 0})
				return earlier(due, retry), err
			}},
		remote(local("sources", 30*time.Second, dues{"sources.exp": events.RenewEvery - events.SourceLifetime, "sources.updated_at": 0},
			func(ctx context.Context, wsp core.WorkspaceID) error { return g.sources.Round(ctx, wsp) })),
		{Name: notifyJob, Limit: 8, Timeout: slow, Run: g.notifyRound, FindEvery: searchEvery,
			Find: func(ctx context.Context, all []core.WorkspaceID) ([]core.WorkspaceID, error) {
				return g.notify.Waiting(ctx, all)
			}},
		// A call that can't be ended fails its round each time, so the pause stays short for the others.
		{Name: leftJob, Run: g.recoverRound, FindEvery: searchEvery, MaxPause: searchEvery,
			Find: func(ctx context.Context, all []core.WorkspaceID) ([]core.WorkspaceID, error) {
				calls, err := g.starts.LeftOver(ctx, all)
				held, aerr := g.approve.LeftOver(ctx, all)
				for _, wsp := range held {
					if !slices.Contains(calls, wsp) {
						calls = append(calls, wsp)
					}
				}
				return calls, errors.Join(err, aerr)
			}},
		finding(jobs.Job{Name: "approvals", Active: true, Delay: sweep, Limit: 1, Run: g.approvalsRound},
			// A stop, a suspension or another ceiling is written on the identity side and wakes nobody. Found here it counts as
			// something that happened in the workspace, so the watches have their round too.
			func(ctx context.Context, all []core.WorkspaceID) ([]core.WorkspaceID, error) {
				return g.live.Changed(ctx, all)
			}),
		{Name: eventsJob, Active: true, Delay: sweep, Limit: 1, Timeout: slow,
			Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
				if _, err := g.events.Sweep(ctx, wsp); err != nil {
					return 0, err
				}
				due, err := g.nextDue(ctx, wsp, dues{"event_queue.expires_at": 0, "event_dead_letters.expires_at": 0})
				return earlier(due, g.events.AcksDue(wsp)), err
			}},
		local("idempotency keys", sweep, dues{"idempotency_keys.expires_at": 0, "idempotency_keys.created_at": idempotency.Stale},
			func(ctx context.Context, wsp core.WorkspaceID) error { _, err := g.idem.Sweep(ctx, wsp); return err }),
		local("withheld values", sweep, dues{"withheld_items.expires_at": 0, "withheld_items.shredded_at": content.DefaultTombstone,
			"content_session_events.expires_at": 0},
			func(ctx context.Context, wsp core.WorkspaceID) error { _, err := g.content.Sweep(ctx, wsp); return err }),
		local("files", sweep, dues{"file_handles.expires_at": 0, "file_stages.expires_at": 0},
			func(ctx context.Context, wsp core.WorkspaceID) error { return g.files.Sweep(ctx, wsp) }),
		local("signed-out devices", sweep, dues{"token_families.end": 0}, g.signOutDevices),
		// Drafts are renewed before they would post, or deleted when their connection ends; and a broker is told of a stop
		// until it confirms.
		remote(local(keptJob, sweep, dues{"kept_items.next_try": 0, "connections.updated_at": keeper.OwedAfter, "browser_runs.over_at": 0},
			func(ctx context.Context, wsp core.WorkspaceID) error { _, err := g.keeper.Sweep(ctx, wsp); return err })),
		remote(jobs.Job{Name: ordersJob, Active: true, Delay: sweep, Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
			if left, err := g.admin.SendOrders(ctx, wsp); err != nil || !left {
				return 0, err
			}
			return sweep, nil
		}}),
		// Access to a browser ends with its lease also when nobody asks any more. The short delay is how late that may be.
		// One that fails is tried again within a minute, and so is whatever became due meanwhile. Only the home workspace has browsers.
		{Name: browsersJob, Home: true, Active: true, Delay: 10 * time.Second, Limit: 1, MaxPause: time.Minute, Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
			round, cancel := context.WithTimeout(ctx, 50*time.Second) // the rest of its minute is for what is due next
			defer cancel()
			failed := g.browsers.Sweep(round)
			next, err := g.nextDue(ctx, wsp, dues{"browser_profiles.lease_end": 0, "browser_sessions.queued_at": browsers.MaxWait, "browser_person_sessions.ends_at": 0})
			if failed != nil {
				return 0, &jobs.Partly{Next: next, Err: errors.Join(failed, err)}
			}
			return next, err
		}},
		local("OAuth flows", sweep, dues{"oauth_flows.expires_at": admin.OAuthStateTTL, "sign_ins_under_way.begun_at": tunnelhub.SignInTime},
			func(ctx context.Context, wsp core.WorkspaceID) error {
				_, err := g.admin.SweepOAuthFlows(ctx, wsp)
				return errors.Join(err, g.hub.GiveUpSignIns(ctx, wsp))
			}),
		local(statesJob, sweep, dues{"connection_activity.rate_limited_until": 0},
			func(ctx context.Context, wsp core.WorkspaceID) error {
				_, err := g.admin.SweepConnectionStates(ctx, wsp)
				return err
			}),
		remote(jobs.Job{Name: "keys", Active: true, Delay: sweep, Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
			if _, done := ensured.Load(wsp); !done { // made by an earlier release: it lacks the purposes added since
				if err := g.keys.Ensure(ctx, wsp); err != nil {
					return 0, err
				}
				ensured.Store(wsp, true)
			}
			err := errors.Join(g.disableRetiredKeys(ctx, wsp), g.rotateDueSigningKeys(ctx, wsp))
			live, rerr := g.runRewrapJobs(ctx, wsp)
			if err = errors.Join(err, rerr); err != nil {
				return 0, err
			}
			if live {
				return sweep, nil
			}
			return g.nextDue(ctx, wsp, dues{"workspace_keys.retire_after": 0, "key_rewrap_jobs.retire_after": 0})
		}}),
		{Name: "audit retention", Delay: sweep, Limit: 1, Timeout: slow, Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
			if g.keepDays == 0 {
				return 0, nil
			}
			before, err := l.PruneBefore(ctx, wsp, g.keepDays)
			if err != nil {
				return 0, err
			}
			if done, ok := pruned.Load(wsp); ok && before.Equal(done.(time.Time)) {
				return 0, nil
			}
			n, err := l.Prune(ctx, wsp, before)
			if n > 0 {
				g.log.Info("old audit entries pruned", "workspace", string(wsp), "count", n)
			}
			if err != nil {
				return 0, err
			}
			pruned.Store(wsp, before)
			return 0, nil
		}},
		local("memberships", sweep, nil, g.reconcileMembers),
		local("read taints", time.Hour, dues{"read_taints.expires_at": 0},
			func(ctx context.Context, wsp core.WorkspaceID) error { _, err := g.taint.Sweep(ctx, wsp); return err }),
		{Name: workJob, Active: true, Delay: time.Hour, Limit: 1, Timeout: slow,
			Run: func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
				return 0, g.work.Sweep(ctx, wsp)
			}},
		local("watch batches", time.Hour, dues{"watch_batches.accepted_at": events.BatchRetention, "write_marks.expires_at": 0},
			func(ctx context.Context, wsp core.WorkspaceID) error { _, err := g.intake.Prune(ctx, wsp); return err }),
		local("delivery markers", time.Hour, nil, func(ctx context.Context, wsp core.WorkspaceID) error { return g.authn.PruneMarkers(ctx, wsp) }),
		local("MCP usage", time.Hour, nil, func(ctx context.Context, wsp core.WorkspaceID) error {
			return g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
				return q.MCPUsagePrune(ctx, string(wsp), g.clock.Now().AddDate(0, 0, -mcpUsageDays).Format(time.DateOnly))
			})
		}),
	}
	for i := range all {
		all[i].Run = unlessDeleting(all[i].Run)
	}
	// The deletions and creations of workspaces are in the home workspace's round: one that is nearly gone, or isn't made yet, has no
	// rounds of its own.
	return append(all, jobs.Job{Name: deletionJob, Home: true, Active: true, Delay: sweep, Limit: 1, Timeout: slow,
		Find: g.removal.Waiting, FindEvery: searchEvery,
		Run: func(ctx context.Context, _ core.WorkspaceID) (time.Duration, error) { return g.removal.Round(ctx) },
	}, jobs.Job{Name: accountsJob, Home: true, Delay: sweep, Limit: 1, Timeout: slow,
		Run: func(ctx context.Context, _ core.WorkspaceID) (time.Duration, error) { return g.accounts.Round(ctx) }, // an account is of no workspace
	}, jobs.Job{Name: managedJob, Home: true, Delay: time.Second, Limit: 1, Timeout: slow, FindEvery: searchEvery,
		Find: func(ctx context.Context, _ []core.WorkspaceID) ([]core.WorkspaceID, error) {
			if waiting, err := g.managed.Waiting(ctx); err != nil || !waiting {
				return nil, err
			}
			return []core.WorkspaceID{g.cfg.Workspace}, nil
		},
		Run: func(ctx context.Context, _ core.WorkspaceID) (time.Duration, error) {
			if err := g.managed.Round(ctx); err != nil {
				return 0, &jobs.Partly{Err: err} // one that can't be finished keeps no other waiting
			}
			return 0, nil
		}})
}

// unlessDeleting takes it as no failure of a job when the database refuses a write because the workspace is being deleted: a
// gateway learns only within a minute that a workspace gets no more rounds.
func unlessDeleting(run func(context.Context, core.WorkspaceID) (time.Duration, error)) func(context.Context, core.WorkspaceID) (time.Duration, error) {
	return func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
		next, err := run(ctx, wsp)
		if store.IsDeleting(err) {
			return 0, nil
		}
		return next, err
	}
}

// nextDue returns how long until the first of due comes in wsp: 0 when none will, less when one has come already.
func (g *gateway) nextDue(ctx context.Context, wsp core.WorkspaceID, due dues) (next time.Duration, err error) {
	if len(due) == 0 {
		return 0, nil
	}
	columns := make([]string, 0, len(due))
	for c := range due {
		columns = append(columns, c)
	}
	var rows []store.NextDueRow
	now := g.clock.Now()
	if err := g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		rows, err = q.NextDue(ctx, columns, string(wsp), now)
		return err
	}); err != nil {
		return 0, err
	}
	for _, r := range rows {
		in := r.At.Add(due[r.Name]).Sub(now)
		if in <= 0 {
			return -1, nil
		}
		next = earlier(next, in)
	}
	return next, nil
}

// earlier returns the shorter of two times until something is due, where 0 is nothing.
func earlier(a, b time.Duration) time.Duration {
	if a == 0 || b != 0 && b < a {
		return b
	}
	return a
}

// mayUse is g.inUse for work that asks only whether.
func (g *gateway) mayUse(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
	_, may, err := g.inUse(ctx, wsp)
	return may, err
}

// notifyRound sends the workspace's notifications that are due. While the workspace may not be used it sends none, and
// afterwards one for all approvals that still wait: what was missed isn't kept.
func (g *gateway) notifyRound(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
	if may, err := core.MayUse(g.mayUse).Allows(ctx, wsp); !may {
		return 0, err
	}
	_, next, err := g.notify.Dispatch(ctx, wsp)
	if err != nil {
		return 0, err
	}
	due, err := g.nextDue(ctx, wsp, dues{"notify_settings.reminder_due": 0, "notify_settings.retry_at": 0, "notify_settings.lease_until": 0})
	if !next.IsZero() {
		due = earlier(due, max(next.Sub(g.clock.Now()), time.Millisecond))
	}
	return due, err
}

// approvalsRound ends the workspace's approvals that are over, and comes back every minute while a service waits for an answer.
func (g *gateway) approvalsRound(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
	_, err := g.approve.Sweep(ctx, wsp)
	if err = errors.Join(err, g.approve.SweepServiceQuestions(ctx, wsp)); err != nil {
		return 0, err
	}
	due, err := g.nextDue(ctx, wsp, dues{"approvals.expires_at": 0, "confirm_challenges.expires_at": approvals.ChallengeGrace, "service_question_calls.drop_at": 0})
	if err != nil {
		return 0, err
	}
	waits, err := g.approve.QuestionsWait(ctx, wsp)
	if waits {
		due = earlier(due, time.Minute)
	}
	return due, err
}

// recoverRound ends the calls of the workspace that a gateway left running when it ended, with what belongs to them, and the
// approvals it left executing whose call had sent nothing.
func (g *gateway) recoverRound(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
	localErr := g.approve.SweepServiceQuestions(ctx, wsp)
	may, serviceErr := core.MayUse(g.mayUse).Allows(ctx, wsp)
	if may && serviceErr == nil {
		serviceErr = g.calls.MaintainServiceQuestions(ctx, wsp)
	}
	return 0, errors.Join(localErr, serviceErr, recoverBoth(ctx, func(ctx context.Context) error {
		n, err := g.starts.Recover(ctx, wsp)
		if n > 0 {
			g.log.Warn("interrupted calls are now unknown", "workspace", string(wsp), "count", n)
		}
		return err
	}, func(ctx context.Context) error {
		n, err := g.approve.Recover(ctx, wsp)
		if n > 0 {
			g.log.Warn("approvals left executing are now unknown", "workspace", string(wsp), "count", n)
		}
		return err
	}))
}

// recoverBoth gives the calls part of a round, whatever keeps them, so that the approvals always have the rest.
func recoverBoth(ctx context.Context, calls, approvals func(context.Context) error) error {
	part, cancel := context.WithTimeout(ctx, callstart.DefaultRound+2*callstart.DefaultWait)
	defer cancel()
	return errors.Join(calls(part), approvals(ctx))
}

// signOutDevices signs out the devices whose sign-in lapsed or was revoked, so their stored status matches Devices.
func (g *gateway) signOutDevices(ctx context.Context, wsp core.WorkspaceID) error {
	n, err := g.tokens.SweepSignedOut(ctx, wsp)
	if n > 0 {
		g.log.Info("devices signed out", "workspace", string(wsp), "reason", "no live sign-in", "count", n)
	}
	return err
}

// disableRetiredKeys disables rotated-out signing keys whose overlap ended (keys rotate-signing): they already stopped
// verifying, this records it.
func (g *gateway) disableRetiredKeys(ctx context.Context, wsp core.WorkspaceID) error {
	expired, err := g.keys.ExpireRetired(ctx, wsp)
	for _, k := range expired {
		g.log.Info("retired key disabled", "workspace", string(wsp), "purpose", string(k.Purpose), "version", k.Version, "kid", k.ID)
	}
	return err
}
