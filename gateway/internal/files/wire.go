package files

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/keywrap"
)

// WireConfig is what the gateway hands the files service at start.
type WireConfig struct {
	Tx        TxFunc
	Workspace core.WorkspaceID
	Instance  string // unique per gateway process
	Release   string
	Keys      *keys.Manager
	Wrapper   keywrap.KeyWrapper
	Hub       *tunnelhub.Hub
	Namer     audit.FileNamer
	// Sniffer is the content sniffer (files/sniff.go). Without it the runtime keeps download ops refused
	// (broker_upgrade_needed), and the fleet row and handle sweep still run.
	Sniffer core.FileSniffer
	Budget  int64 // bytes; 0 uses DefaultBudget
	Clock   core.Clock
	// Sessions gives a web session's DPoP key for the handles (HandlesConfig.Sessions).
	Sessions core.WebSessions
	// Rules is the policy engine's files section: with it the file step caps every transfer at files.max_bytes and an
	// inline delivery passes the allowlist after the sniff (RuntimePolicy).
	Rules FileRulesSource
	// OnStaged and OnStageDeleted record file.staged and file.stage_deleted; both may be nil.
	OnStaged       func(ctx context.Context, p core.Principal, f core.StageFacts)
	OnStageDeleted func(ctx context.Context, wsp core.WorkspaceID, id core.StageID, why core.StageDeleteReason)
}

// Wired is the files service's parts as the gateway runs them.
type Wired struct {
	Runtime *opruntime.Files // opruntime.Config.Files
	Handles *Handles
	Fleet   *Fleet
	Budget  *Budget
	Gate    Gate
	Stages  *Stages      // staged uploads
	Stager  StageService // POST /v1/stages
}

// Wire builds the files service's parts.
func Wire(cfg WireConfig) (*Wired, error) {
	if cfg.Hub == nil || cfg.Keys == nil {
		return nil, errors.New("files: Hub and Keys are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	h, err := NewHandles(HandlesConfig{Tx: cfg.Tx, Keys: cfg.Keys, Wrapper: cfg.Wrapper, Clock: cfg.Clock, Sessions: cfg.Sessions})
	if err != nil {
		return nil, err
	}
	fl, err := NewFleet(FleetConfig{Tx: cfg.Tx, Workspace: cfg.Workspace, Instance: cfg.Instance, Release: cfg.Release,
		Clock: cfg.Clock})
	if err != nil {
		return nil, err
	}
	limit := cfg.Budget
	if limit <= 0 {
		limit = DefaultBudget
	}
	b := NewBudget(limit)
	g := Gate{Fleet: fl, Brokers: cfg.Hub}
	hub := cfg.Hub
	rt := &opruntime.Files{Gate: g, Handles: h, Approvals: Approvals{Tx: cfg.Tx, Clock: cfg.Clock},
		Streams: opruntime.StreamRouterFunc(func(ctx context.Context, req core.ExecRequest) (opruntime.FileStream, error) {
			st, err := hub.ExecuteStream(ctx, req)
			if err != nil {
				return nil, err // never a typed nil in the interface
			}
			return st, nil
		}),
		Sniffer: cfg.Sniffer, Budget: b, Namer: cfg.Namer}
	if cfg.Rules != nil { // files.max_bytes and the inline allowlist in the file step
		rt.Policy = RuntimePolicy{Rules: cfg.Rules}
	}
	st, err := NewStages(StagesConfig{Tx: cfg.Tx, Keys: cfg.Keys, Wrapper: cfg.Wrapper, Budget: b, Clock: cfg.Clock,
		OnDelete: cfg.OnStageDeleted})
	if err != nil {
		return nil, err
	}
	return &Wired{Runtime: rt, Handles: h, Fleet: fl, Budget: b, Gate: g, Stages: st,
		Stager: StageService{Stages: st, Handles: h, Rules: cfg.Rules, OnStaged: cfg.OnStaged}}, nil
}

// Run records this instance at once, then keeps its fleet row fresh and sweeps expired handles until ctx ends.
// Errors go to onErr (may be nil).
func (w *Wired) Run(ctx context.Context, wsp core.WorkspaceID, onErr func(error)) {
	report := func(err error) {
		if err != nil && ctx.Err() == nil && onErr != nil {
			onErr(err)
		}
	}
	report(w.Fleet.Beat(ctx))
	done := make(chan struct{})
	go func() { defer close(done); w.Fleet.Run(ctx, onErr) }()
	defer func() { <-done }()
	tick := time.NewTicker(FleetHeartbeat)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_, err := w.Handles.Sweep(ctx, wsp)
			report(err)
			_, err = w.Stages.Sweep(ctx, wsp)
			report(err)
		}
	}
}

// InstanceName names this gateway process for the fleet table: host name and process id, at most 128 bytes.
func InstanceName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		h = "gateway"
	}
	return truncate(h, 100) + "/" + strconv.Itoa(os.Getpid())
}
