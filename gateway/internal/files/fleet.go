package files

import (
	"context"
	"errors"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// The gateway fleet's file protocol (25 Receipt v3, rolling upgrades). Brokers emit receipt v3 for file
// steps, which a gateway instance built before file downloads can't read: it would stop at the first one in reconcile
// or in a broker's receipt export. So a gateway honours a broker's Hello.file_protocol only while every live instance
// of the deployment speaks the file protocol: each instance records its release and file protocol at start and on a
// heartbeat, and download ops stay hidden (broker_upgrade_needed) while any instance seen within FleetLive reports
// less.
//
// An instance built before file downloads writes no row at all, and no release records its broker sessions anywhere
// else (broker_sessions is in the schema but nothing writes it), so this check can't see one; the operator's rolling
// order (brokers first, then every gateway) and the runbook cover that case. Fail closed otherwise: no live row for
// this instance counts as an older fleet.

// Fleet timings.
const (
	FleetHeartbeat = time.Minute     // how often an instance refreshes its row
	FleetLive      = 3 * time.Minute // an instance not seen for this long no longer counts
	fleetCache     = 10 * time.Second
)

// FleetConfig wires a Fleet. Tx, Workspace and Instance are required.
type FleetConfig struct {
	Tx        TxFunc
	Workspace core.WorkspaceID
	Instance  string // this instance's name, unique in the deployment (InstanceName)
	Release   string // this instance's release, for operators
	// FileProtocol is what this instance speaks; default grant.FileProtocol. Tests set 0 to stand in for an instance
	// without the file protocol.
	FileProtocol *uint32
	Clock        core.Clock
}

// Fleet records this gateway instance and answers whether the whole fleet speaks the file protocol.
type Fleet struct {
	cfg FleetConfig

	mu      sync.Mutex
	checked time.Time
	ok      bool
}

// NewFleet returns a Fleet.
func NewFleet(cfg FleetConfig) (*Fleet, error) {
	if cfg.Tx == nil || cfg.Workspace == "" || cfg.Instance == "" {
		return nil, errors.New("files: fleet: Tx, Workspace and Instance are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.FileProtocol == nil {
		p := uint32(grant.FileProtocol)
		cfg.FileProtocol = &p
	}
	return &Fleet{cfg: cfg}, nil
}

// Beat records this instance now (at start and every FleetHeartbeat) and forgets instances not seen for ten times
// FleetLive.
func (f *Fleet) Beat(ctx context.Context) error {
	now := f.cfg.Clock.Now()
	err := f.cfg.Tx(ctx, f.cfg.Workspace, func(q *store.Queries) error {
		if err := q.GatewayInstanceUpsert(ctx, store.GatewayInstanceUpsertParams{WorkspaceID: string(f.cfg.Workspace),
			Instance: f.cfg.Instance, Release: f.cfg.Release, FileProtocol: int32(min(*f.cfg.FileProtocol, 1<<20)),
			Now: now}); err != nil {
			return err
		}
		_, err := q.GatewayInstanceSweep(ctx, string(f.cfg.Workspace), now.Add(-10*FleetLive))
		return err
	})
	f.mu.Lock()
	f.checked = time.Time{} // re-read at the next check
	f.mu.Unlock()
	return err
}

// Run beats every FleetHeartbeat until ctx ends; errors are passed to onErr (may be nil).
func (f *Fleet) Run(ctx context.Context, onErr func(error)) {
	t := time.NewTicker(FleetHeartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := f.Beat(ctx); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}

// Ready reports whether every live instance speaks the file protocol (at least grant.FileProtocol), with this
// instance among them. The answer is cached for a few seconds; any store error is "not ready".
func (f *Fleet) Ready(ctx context.Context) bool {
	now := f.cfg.Clock.Now()
	f.mu.Lock()
	if !f.checked.IsZero() && now.Sub(f.checked) < fleetCache && !now.Before(f.checked) {
		ok := f.ok
		f.mu.Unlock()
		return ok
	}
	f.mu.Unlock()
	ok := false
	_ = f.cfg.Tx(ctx, f.cfg.Workspace, func(q *store.Queries) error {
		r, err := q.GatewayInstanceFileProtocol(ctx, f.cfg.Instance, string(f.cfg.Workspace), now.Add(-FleetLive))
		if err != nil {
			return err
		}
		ok = r.Self && r.Live > 0 && r.Lowest >= grant.FileProtocol && *f.cfg.FileProtocol >= grant.FileProtocol
		return nil
	})
	f.mu.Lock()
	f.checked, f.ok = now, ok
	f.mu.Unlock()
	return ok
}

// BrokerProtocol returns the Hello.file_protocol of a connected broker (*tunnelhub.Hub implements it).
type BrokerProtocol interface {
	FileProtocol(wsp core.WorkspaceID, brk core.BrokerID) (uint32, bool)
}

// Gate decides whether downloads run on a broker now: the broker's Hello.file_protocol is 1 and the fleet is
// Ready. It implements the op runtime's download gate (opruntime.DownloadGate).
type Gate struct {
	Fleet   *Fleet
	Brokers BrokerProtocol
}

// DownloadsReady returns nil when the broker and every gateway instance speak the file protocol, and
// broker_upgrade_needed otherwise (25 Grant and verification: download ops stay hidden).
func (g Gate) DownloadsReady(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID) error {
	if g.Brokers == nil || g.Fleet == nil {
		return upgradeNeeded("file downloads are not enabled on this gateway")
	}
	if p, ok := g.Brokers.FileProtocol(wsp, brk); !ok || p < grant.FileProtocol {
		return upgradeNeeded("the connection's broker does not speak the file protocol")
	}
	if !g.Fleet.Ready(ctx) {
		return upgradeNeeded("a gateway instance of this deployment does not speak the file protocol")
	}
	return nil
}

func upgradeNeeded(detail string) error { return kelso.New(problem.BrokerUpgradeNeeded, detail) }
