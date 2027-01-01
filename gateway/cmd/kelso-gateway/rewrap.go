package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/notify"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// rewrapSources are every place a workspace keeps data keys wrapped by a KEK purpose (ADR-0053 inventory). A new
// table holding a wrapped data key must be listed here, or the re-wrap job would retire a version it still needs:
// TestRewrapSourcesCoverEveryWrappedColumn checks the schema against this list.
func rewrapSources() []rewrap.Source {
	return []rewrap.Source{approvals.InputKeys{}, approvals.ServiceCallKeys{}, approvals.ServiceQuestionKeys{}, approvals.ServiceAnswerKeys{}, content.ValueKeys{}, tunnelhub.CAKeys{}, events.SubscriptionKeys{}, files.HandleKeys{}, files.StageKeys{},
		notify.DestKeys{}, notify.StagedKeys{}, upstream.SecretKeys{}, upstream.EventSecretKeys{}, upstream.RefreshKeys{}, upstream.RequestKeys{},
		upstream.SessionKeys{}, managed.ConnectSessionKeys{}, managed.ConnectTransientKeys{}}
}

// runnerName names this process in a job's progress: the host and the process id.
func runnerName(role string) string {
	h, _ := os.Hostname()
	return fmt.Sprintf("%s %s pid %d", role, h, os.Getpid())
}

// newRewrapRunner is the re-wrap job's runner over the gateway's sources. The serving gateway owns its audit pins
// (owns); a host command only checks them. Every retirement is audited (key.retired) in its own transaction.
func newRewrapRunner(st *store.Store, km *keys.Manager, alog *audit.Log, pins *audit.FilePins, owns bool, clock core.Clock, log *slog.Logger) (*rewrap.Runner, error) {
	role := "kelso-gateway keys"
	if owns {
		role = "kelso-gateway serve"
	}
	var locals []rewrap.Local
	if pins != nil {
		locals = append(locals, pins)
	}
	return rewrap.New(rewrap.Config{Store: st, Keys: km, Sources: rewrapSources(), Local: locals, OwnsLocal: owns, Clock: clock,
		Runner: runnerName(role), Log: log,
		OnRetire: func(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, j rewrap.Job, retired []keys.Key) error {
			var vs, kids []string
			for _, k := range retired {
				vs = append(vs, fmt.Sprint(k.Version))
				kids = append(kids, k.ID)
			}
			return alog.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem, Event: "key.retired",
				Time: clock.Now(), Fields: map[string]any{"purpose": string(j.Purpose), "active_version": j.ToVersion,
					"retired_versions": strings.Join(vs, ","), "retired": strings.Join(kids, ","), "moved": j.Moved}})
		}})
}

// runRewrapJobs runs the workspace's re-wrap jobs for a bounded time (ADR-0053), and reports whether one goes on. Several
// gateway instances may run them at once: they take turns on each job.
func (g *gateway) runRewrapJobs(ctx context.Context, wsp core.WorkspaceID) (live bool, err error) {
	jobs, err := g.rewrap.Run(ctx, wsp, rewrapBudget) // the jobs that went on are there beside an error
	for _, j := range jobs {
		live = live || j.Live()
		if j.Live() || j.State == rewrap.StateStuck {
			left := int64(-1)
			if j.Remaining != nil {
				left = *j.Remaining
			}
			lvl := slog.LevelInfo
			if j.State == rewrap.StateStuck {
				lvl = slog.LevelWarn
			}
			g.log.Log(ctx, lvl, "key re-wrap job", "workspace", string(wsp), "purpose", string(j.Purpose), "to_version", j.ToVersion,
				"state", j.State, "moved", j.Moved, "left_at_last_count", left, "pass", j.Pass, "error", j.LastError)
		}
	}
	return live, err
}

// rewrapBudget bounds the re-wrap work of one round, so other workspaces get their turn.
const rewrapBudget = 20 * time.Second
