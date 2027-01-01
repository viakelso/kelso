package events

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Source timing (23 Source records: a source lapses unless renewed; default 24 h, renewed hourly).
const (
	SourceLifetime = 24 * time.Hour
	RenewEvery     = time.Hour
)

// DefaultSourcesPerConnection is the most live sources on one connection (23 Watches, Limits).
const DefaultSourcesPerConnection = 50

// syncBatch is how many sources a Sync reads at once.
const syncBatch = 100

const (
	// brokerTimeout bounds one proposal or renewal round-trip to a broker.
	brokerTimeout = 10 * time.Second
	// kickTimeout bounds one background Sync started by Kick.
	kickTimeout = 2 * time.Minute
	// RetryFailingAfter is how long a source a broker refused waits before it is proposed again.
	RetryFailingAfter = time.Hour
)

// Tunnel is what the source manager needs of the broker tunnel: the broker holding a connection's record, change
// proposals and source renewals. *tunnelhub.Hub implements it.
type Tunnel interface {
	Pick(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (core.BrokerID, error)
	Propose(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error)
	RenewSource(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, r *brokerv1.SourceRenew) error
	// ConsumerProtocol returns a connected broker's Hello.consumer_protocol, 0 for one that isn't connected.
	ConsumerProtocol(wsp core.WorkspaceID, brk core.BrokerID) uint32
}

// TxFunc runs fn in a transaction scoped to a workspace: *store.Store.WithWorkspace.
type TxFunc func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// SourceConfig wires Sources. Tx and Kinds are required; Tunnel may be set later with SetTunnel (the tunnel hub
// is built with the source manager as its hook).
type SourceConfig struct {
	Tx     TxFunc
	Kinds  *WatchKinds
	Tunnel Tunnel
	Audit  core.AuditLog // optional: source.failing on a refused proposal
	Clock  core.Clock
	Log    *slog.Logger
	// PerConnection is the most live sources on one connection; 0 means DefaultSourcesPerConnection.
	PerConnection int
	// InUse says whether sources may be proposed and renewed, and for which watches; removals go out whatever it says.
	InUse core.InUse
}

// Sources implements core.SourceManager (23 Sources and the broker). The database is the truth: Ensure and
// Release change rows in the caller's transaction and mark what the brokers must be told; Sync tells them (a
// ChangeProposal SOURCE to the broker holding the connection's record), after the commit and again from Round until
// it lands. So a watch whose transaction fails leaves no source at any broker, and a broker that was away hears
// about everything when it comes back.
type Sources struct {
	cfg    SourceConfig
	tunnel struct {
		sync.RWMutex
		t Tunnel
	}

	mu         sync.Mutex
	workspaces map[core.WorkspaceID]*workspaceSync
	wg         sync.WaitGroup // background syncs started by Kick
	batch      int32          // syncBatch and brokerTimeout, less in tests
	timeout    time.Duration
	base       context.Context    // the background syncs' context, cancelled by Close
	stop       context.CancelFunc // cancels base
}

// workspaceSync serialises one workspace's Syncs (workspaces never wait for each other) and tracks its background sync.
type workspaceSync struct {
	mu      sync.Mutex
	running bool // a Kick goroutine is running (guarded by Sources.mu)
	again   bool // a Kick came while it ran: run once more (guarded by Sources.mu)
	// tried are the sources that a Sync got to before its time was over. The next one begins with the others, so that brokers
	// that don't answer can't use up the time of every Sync.
	tried []string
}

var _ core.SourceManager = (*Sources)(nil)

// NewSources returns a source manager.
func NewSources(cfg SourceConfig) (*Sources, error) {
	if cfg.Tx == nil || cfg.Kinds == nil || cfg.InUse == nil {
		return nil, errors.New("events: Sources needs Tx, Kinds and InUse")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.PerConnection <= 0 {
		cfg.PerConnection = DefaultSourcesPerConnection
	}
	s := &Sources{cfg: cfg, batch: syncBatch, timeout: brokerTimeout, workspaces: map[core.WorkspaceID]*workspaceSync{}}
	s.base, s.stop = context.WithCancel(context.Background())
	s.tunnel.t = cfg.Tunnel
	return s, nil
}

// SetTunnel sets the broker tunnel (once the hub exists).
func (s *Sources) SetTunnel(t Tunnel) {
	s.tunnel.Lock()
	s.tunnel.t = t
	s.tunnel.Unlock()
}

// workspace returns the sync state of a workspace; the caller holds s.mu.
func (s *Sources) workspace(wsp core.WorkspaceID) *workspaceSync {
	t, ok := s.workspaces[wsp]
	if !ok {
		t = &workspaceSync{}
		s.workspaces[wsp] = t
	}
	return t
}

// Kick runs Sync for a workspace in the background, after a commit that marked sources: a slow or absent broker
// never holds up the caller. Kicks that come while one runs make it run once more. A failure leaves the marks for
// Round.
func (s *Sources) Kick(wsp core.WorkspaceID) {
	if s.tun() == nil || s.base.Err() != nil {
		return
	}
	s.mu.Lock()
	t := s.workspace(wsp)
	if t.running {
		t.again = true
		s.mu.Unlock()
		return
	}
	t.running = true
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		for {
			ctx, cancel := context.WithTimeout(s.base, kickTimeout)
			if _, err := s.Sync(ctx, wsp); err != nil {
				s.cfg.Log.WarnContext(ctx, "source sync", "err", err.Error())
			}
			cancel()
			s.mu.Lock()
			if !t.again {
				t.running = false
				s.mu.Unlock()
				return
			}
			t.again = false
			s.mu.Unlock()
		}
	}()
}

// Wait waits for the background syncs Kick started (tests).
func (s *Sources) Wait() { s.wg.Wait() }

// Close cancels the background syncs and waits for them (shutdown): their marks stay for the next start. Kick
// does nothing after Close.
func (s *Sources) Close() {
	s.stop()
	s.wg.Wait()
}

func (s *Sources) tun() Tunnel {
	s.tunnel.RLock()
	defer s.tunnel.RUnlock()
	return s.tunnel.t
}

// cadence returns a source's cadence for a cap: the spec's min_s, and max_s at most the longest interval that still
// meets the cap when a poll takes 0.5 s a request (latency.PollInterval: cap − the poll − the 5 s margin), so an idle
// source never polls at a cadence that leaves its cap no room (a kind whose max_s equalled its cap delivered after 1m1s
// on a 1m cap). The spec's max_s is the kind's cadence at its own cap (Kind.Cap): a source with a looser cap polls
// slower, at its cap's room, so a looser cap really costs less of the poll budget (23 Admission: an owner trades
// latency for capacity).
func cadence(k *Kind, capS int) (minS, maxS int, err error) {
	room := int(latency.PollInterval(k.RequestsPerPoll(), time.Duration(capS)*time.Second) / time.Second)
	minS, maxS = k.Spec.Cadence.MinS, min(k.Spec.Cadence.MaxS, capS, room)
	if own := k.Cap(); own > 0 && time.Duration(capS)*time.Second > own {
		maxS = max(maxS, min(capS, room))
	}
	if minS < brokerlocal.MinSourceCadenceS || minS > maxS || capS < brokerlocal.MinSourceCapS || capS > brokerlocal.MaxSourceCapS {
		return 0, 0, kelso.New(problem.InvalidInput, "the kind can't be polled within the events' latency cap")
	}
	return minS, maxS, nil
}

// connKind returns the kind of a connection's connector major.
func (s *Sources) connKind(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, kind string) (*Kind, error) {
	rows, err := q.WatchConnection(ctx, string(wsp), string(con))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, kelso.New(problem.NotFound, "connection")
	}
	k, err := s.cfg.Kinds.Kind(rows[0].Connector, int(rows[0].ConnectorMajor), kind)
	if err != nil {
		return nil, kelso.New(problem.WatchKindUnknown, "")
	}
	return k, nil
}

// Ensure implements core.SourceManager. The source of the key is reused (its cap tightened when the request's is
// tighter); a new one is admitted against the connection's source limit and its rate group's poll budget at the
// sources' caps, and inserted pending. Admission runs under a per-connection lock in q's transaction.
func (s *Sources) Ensure(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r core.SourceRequest) (core.Source, error) {
	if k := r.Root.Kind(); k != ids.KindUser && k != ids.KindAgent || len(r.Args) == 0 || len(r.Args) > brokerlocal.MaxSourceArgsBytes {
		return core.Source{}, kelso.New(problem.InvalidInput, "source")
	}
	k, err := s.connKind(ctx, q, wsp, r.Connection, r.Kind)
	if err != nil {
		return core.Source{}, err
	}
	minS, maxS, err := cadence(k, r.CapS)
	if err != nil {
		return core.Source{}, err
	}
	if err := q.SourceLockConnection(ctx, string(wsp), string(r.Connection)); err != nil {
		return core.Source{}, err
	}
	h := sha256.Sum256(r.Args)
	now := s.cfg.Clock.Now()
	agents := !r.WithoutAgent
	r.WithoutAgent = r.WithoutAgent && !r.Shared
	rows, err := q.SourceByKey(ctx, store.SourceByKeyParams{WorkspaceID: string(wsp), ConnectionID: string(r.Connection), AnyUse: r.Shared,
		Kind: r.Kind, ArgsHash: h[:], RootPrincipalID: string(r.Root), Consumer: string(r.Consumer), WithoutAgent: r.WithoutAgent})
	if err != nil {
		return core.Source{}, err
	}
	if len(rows) > 0 {
		row := rows[0]
		if r.CapS < int(row.CapS) {
			if err := s.admit(ctx, q, wsp, r.Connection, k, r.CapS, row.ID, string(r.Leaves)); err != nil {
				return core.Source{}, err
			}
			if err := q.SourceSetCadence(ctx, store.SourceSetCadenceParams{CapS: int32(r.CapS), MinS: int32(minS), //nolint:gosec // bounded by cadence
				MaxS: int32(maxS), Now: now, WorkspaceID: string(wsp), ID: row.ID}); err != nil { //nolint:gosec // bounded by cadence
				return core.Source{}, err
			}
			row.CapS, row.MinS, row.MaxS = int32(r.CapS), int32(minS), int32(maxS) //nolint:gosec // bounded by cadence
		}
		if agents && row.WithoutAgent {
			// The broker goes by what the source says, also on the day a rule begins and the gateway is down.
			if _, err := q.SourceForAgents(ctx, now, string(wsp), row.ID); err != nil {
				return core.Source{}, err
			}
			row.WithoutAgent = false
		}
		return sourceOf(row), nil
	}
	n, err := q.SourceCountConnection(ctx, string(wsp), string(r.Connection))
	if err != nil {
		return core.Source{}, err
	}
	if n >= int64(s.cfg.PerConnection) {
		return core.Source{}, kelso.New(problem.LimitExceeded, problem.LimitSources)
	}
	if err := s.admit(ctx, q, wsp, r.Connection, k, r.CapS); err != nil {
		return core.Source{}, err
	}
	group, _, _ := k.RateGroup()
	row := store.Source{WorkspaceID: string(wsp), ID: ids.New(ids.PrefixSource), ConnectionID: string(r.Connection),
		Kind: r.Kind, Args: r.Args, ArgsHash: h[:], RootPrincipalID: string(r.Root), Consumer: string(r.Consumer), WithoutAgent: r.WithoutAgent, CapS: int32(r.CapS), //nolint:gosec // bounded by cadence
		MinS: int32(minS), MaxS: int32(maxS), Exp: now.Add(SourceLifetime), Status: string(core.SourcePending), //nolint:gosec // bounded by cadence
		RateGroup: group, RequestsPerPoll: int32(k.RequestsPerPoll())} //nolint:gosec // at most 64 (manifest lint)
	if err := q.SourceInsert(ctx, store.SourceInsertParams{WorkspaceID: row.WorkspaceID, ID: row.ID,
		ConnectionID: row.ConnectionID, Kind: row.Kind, Args: row.Args, ArgsHash: row.ArgsHash,
		RootPrincipalID: row.RootPrincipalID, Consumer: row.Consumer, WithoutAgent: row.WithoutAgent, CapS: row.CapS, MinS: row.MinS, MaxS: row.MaxS, Exp: row.Exp,
		RateGroup: row.RateGroup, RequestsPerPoll: row.RequestsPerPoll, Now: now}); err != nil {
		return core.Source{}, err
	}
	return sourceOf(row), nil
}

// ceilingRate is the rate of the ceiling the connection's broker reported (connections.stored_ceiling); zero when
// none is stored yet, which leaves every rate group as its manifest declares it.
func ceilingRate(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID) (brokerlocal.Rate, error) {
	rows, err := q.ConnectionGet(ctx, string(wsp), string(con))
	if err != nil {
		return brokerlocal.Rate{}, err
	}
	i := slices.IndexFunc(rows, func(r store.Connection) bool { return r.ID == string(con) })
	if i < 0 || len(rows[i].StoredCeiling) == 0 {
		return brokerlocal.Rate{}, nil
	}
	var c struct {
		Rate struct {
			RPS   uint `json:"rps"`
			Burst uint `json:"burst"`
		} `json:"rate"`
	}
	if json.Unmarshal(rows[i].StoredCeiling, &c) != nil {
		return brokerlocal.Rate{}, nil
	}
	return brokerlocal.Rate{RPS: c.Rate.RPS, Burst: c.Rate.Burst}, nil
}

// admit checks the rate groups' poll budgets (23 Cadence, budgets and backoff): Σ latency.SourcePollRate
// (requests_per_poll every min(cap_s − 5 − 0.5 × requests_per_poll, max_s): the interval the broker really polls an
// idle source at) over the budget's live sources, with this source at capS and without those in not (its own
// share as it is, and a source that its last watch leaves for it), must stay within the group's poll share of its rate. A kind whose fan-out's recency request has a rate
// group of its own (manifest.FirstRateGroup: Slack's DM poll's search.messages) draws on two groups, one request a
// poll from that one and the rest from its own (manifest.GroupPollRate): both must fit, and each group counts every
// source that draws on it, of any kind (a DM source's search beside the mention sources). The budget is the
// connection's own, or, once its broker reported that the connection shares a service app's (BudgetShare), the
// app's: the sources of every connection sharing it count, under a lock on the share. A refusal names poll_budget
// or poll_budget_shared and the tightest cap at which the source would fit (FitCapS), if one does. A manifest
// without a rate group for the kind admits by the source count alone. A group without a published rate
// (manifest.RateGroup.CeilingRate: the mail connector's) counts at the connection's ceiling rate, as its broker runs it.
func (s *Sources) admit(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, k *Kind, capS int, not ...string) error {
	rate, err := ceilingRate(ctx, q, wsp, con)
	if err != nil {
		return err
	}
	groups := k.RateGroupsAt(rate)
	if len(groups) == 0 {
		return nil
	}
	share, sharing := "", 0
	sh, err := q.ConnectionBudgetShareOf(ctx, string(wsp), string(con))
	if err != nil {
		return err
	}
	if len(sh) > 0 {
		share, sharing = sh[0].Share, int(sh[0].Connections)
		if err := q.SourceLockShare(ctx, string(wsp), string(con)); err != nil {
			return err
		}
	}
	others := make([]float64, len(groups))
	for i, g := range groups {
		rows, err := q.SourceBudgetOfGroup(ctx, store.SourceBudgetOfGroupParams{WorkspaceID: string(wsp), RateGroup: g.Name,
			AlsoKinds: k.firstKinds(g.Name), ConnectionID: string(con), Share: share})
		if err != nil {
			return err
		}
		for _, r := range rows {
			if slices.Contains(not, r.ID) || r.CapS <= 0 {
				continue
			}
			others[i] += k.rowRate(r, g.Name)
		}
	}
	// A relative epsilon, so sources_at_cap sources exactly at the budget fit despite rounding.
	spec := k.groupSpec()
	fits := func(c int) bool {
		_, maxS, err := cadence(k, c)
		if err != nil {
			return false
		}
		for i, g := range groups {
			if others[i]+manifest.GroupPollRate(spec, g.Name, time.Duration(c)*time.Second,
				time.Duration(maxS)*time.Second) > g.Budget*(1+1e-9) {
				return false
			}
		}
		return true
	}
	if fits(capS) {
		return nil
	}
	limit := problem.LimitPollBudget
	if sharing > 1 {
		limit = problem.LimitPollBudgetShared
	}
	return &kelso.Error{Code: problem.LimitExceeded, Detail: limit, FitCapS: fitCap(capS, fits)}
}

// fitCap returns the tightest cap past capS, in whole seconds up to brokerlocal.MaxSourceCapS, at which fits holds,
// or 0 when none does. A looser cap never needs more of the budget (cadence: max_s grows with the cap's room), so the
// search is a bisection.
func fitCap(capS int, fits func(int) bool) int {
	lo, hi := capS, brokerlocal.MaxSourceCapS
	if hi <= lo || !fits(hi) {
		return 0
	}
	for hi-lo > 1 { // fits(hi), !fits(lo)
		mid := lo + (hi-lo)/2
		if fits(mid) {
			hi = mid
		} else {
			lo = mid
		}
	}
	return hi
}

// Release implements core.SourceManager: when no watch is left on the source it is removed (the brokers are told
// with exp 0); otherwise its cap and cadence follow the remaining watches (the tightest wins), so a source loosens
// when its tightest watch goes.
func (s *Sources) Release(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.SourceID) error {
	rows, err := q.SourceGetForUpdate(ctx, string(wsp), string(id))
	if err != nil || len(rows) == 0 {
		return err
	}
	row := rows[0]
	if row.Status == "removed" {
		return nil
	}
	now := s.cfg.Clock.Now()
	ws, err := q.WatchesOfSource(ctx, string(wsp), string(id))
	if err != nil {
		return err
	}
	if len(ws) == 0 {
		return q.SourceRemove(ctx, now, string(wsp), string(id))
	}
	capS := int(ws[0].CapS)
	for _, w := range ws[1:] {
		capS = min(capS, int(w.CapS))
	}
	if capS <= int(row.CapS) {
		// Unchanged, or tighter: only Ensure tightens a source, after admission against the poll budget; a
		// release only loosens.
		return nil
	}
	k, err := s.connKind(ctx, q, wsp, core.ConnectionID(row.ConnectionID), row.Kind)
	if err != nil {
		return err
	}
	minS, maxS, err := cadence(k, capS)
	if err != nil {
		return err
	}
	return q.SourceSetCadence(ctx, store.SourceSetCadenceParams{CapS: int32(capS), MinS: int32(minS), MaxS: int32(maxS), //nolint:gosec // bounded by cadence
		Now: now, WorkspaceID: string(wsp), ID: string(id)})
}

// Get implements core.SourceManager.
func (s *Sources) Get(ctx context.Context, wsp core.WorkspaceID, id core.SourceID) (core.Source, error) {
	var out core.Source
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.SourceGet(ctx, string(wsp), string(id))
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return kelso.New(problem.NotFound, "source")
		}
		out = sourceOf(rows[0])
		return nil
	})
	return out, err
}

func sourceOf(r store.Source) core.Source {
	out := core.Source{ID: core.SourceID(r.ID), Connection: core.ConnectionID(r.ConnectionID), Kind: r.Kind,
		Root: core.PrincipalID(r.RootPrincipalID), CapS: int(r.CapS), MinS: int(r.MinS), MaxS: int(r.MaxS), Exp: r.Exp,
		Status: core.SourceStatus(r.Status)}
	copy(out.ArgsHash[:], r.ArgsHash)
	if r.BrokerID != nil {
		out.Broker = core.BrokerID(*r.BrokerID)
	}
	return out
}

// record returns the source record of a row: the record to create, or with remove the removal (exp 0).
func record(r store.Source, exp time.Time, remove bool) brokerlocal.SourceRecord {
	if remove {
		return brokerlocal.SourceRecord{V: brokerlocal.Version, ID: r.ID, Con: r.ConnectionID}
	}
	return brokerlocal.SourceRecord{V: brokerlocal.Version, ID: r.ID, Con: r.ConnectionID, Kind: r.Kind, Args: r.Args,
		Cadence: brokerlocal.Cadence{MinS: uint32(r.MinS), MaxS: uint32(r.MaxS)}, CapS: uint32(r.CapS), //nolint:gosec // checked by the table
		Root: r.RootPrincipalID, Consumer: r.Consumer, WithoutAgent: r.WithoutAgent, Exp: uint64(exp.Unix())} //nolint:gosec // a time after 1970
}

// Sync tells the brokers about every source still marked: a SOURCE proposal of the record (exp now + 24 h) to the
// broker holding the connection's record, or a removal (exp 0) to the broker that accepted it. A broker that isn't
// connected keeps the mark for the next Sync, and one that has to be updated first (held) until it connects again. A
// refused proposal fails the source with the broker's code (source.failing). In a workspace that may not be used only the removals go out. It returns how many sources it settled.
func (s *Sources) Sync(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	t := s.tun()
	if t == nil {
		return 0, nil
	}
	s.mu.Lock()
	ts := s.workspace(wsp)
	s.mu.Unlock()
	ts.mu.Lock()
	defer ts.mu.Unlock()
	began, may, merr := s.cfg.InUse.Now(ctx, wsp)
	silent := map[core.BrokerID]bool{}
	checks := &sourceVisibility{}
	var settled, failed []string // what this Sync has tried itself: it tries nothing twice
	for first := len(ts.tried) == 0; ; {
		var rows []store.Source
		if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
			rows, err = q.SourcesToSync(ctx, store.SourcesToSyncParams{WorkspaceID: string(wsp), Propose: may, Epoch: began.Stops,
				Tried: slices.Concat(ts.tried, settled), Lim: s.batch})
			return err
		}); err != nil {
			return len(settled), errors.Join(merr, err, errors.Join(checks.errs...))
		}
		if len(rows) == 0 {
			if first {
				ts.tried = nil
				return len(settled), errors.Join(merr, errors.Join(checks.errs...))
			}
			first, ts.tried = true, slices.Clone(failed) // now those that the Sync before had tried
			continue
		}
		for _, r := range rows {
			if ctx.Err() != nil {
				return len(settled), errors.Join(merr, errors.Join(checks.errs...)) // they stay marked
			}
			if s.syncRow(ctx, t, wsp, r, silent, checks) {
				settled = append(settled, r.ID) // not in ts.tried: marked anew, as a removal, it waits for no other
				continue
			}
			failed, ts.tried = append(failed, r.ID), append(ts.tried, r.ID)
		}
	}
}

// syncRow syncs one source and logs why it can't.
func (s *Sources) syncRow(ctx context.Context, t Tunnel, wsp core.WorkspaceID, r store.Source, silent map[core.BrokerID]bool, checks *sourceVisibility) bool {
	ok, err := s.syncOne(ctx, t, wsp, r, silent, checks)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "source sync", "source", r.ID, "err", err.Error())
	}
	return ok && err == nil
}

// TellsUse implements core.SourceManager.
func (s *Sources) TellsUse(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (tells, reachable bool) {
	t := s.tun()
	if t == nil {
		return false, false
	}
	brk, err := t.Pick(ctx, wsp, con)
	if err != nil {
		return false, false
	}
	return t.ConsumerProtocol(wsp, brk) >= grant.SourceUseProtocol, true
}

// held says whether r has to wait before brk is told of it. A broker that doesn't know consumers, or a source's use, would
// refuse one that says it: it waits for the broker's update. Another waits while brk has one that it would take for the same and
// refuse this: an app's from before without its name, or one that has got the other use since.
func (s *Sources) held(ctx context.Context, t Tunnel, wsp core.WorkspaceID, brk core.BrokerID, r store.Source) (bool, error) {
	knows, needs := t.ConsumerProtocol(wsp, brk), uint32(0)
	switch {
	case r.WithoutAgent:
		needs = grant.SourceUseProtocol
	case r.Consumer != "":
		needs = grant.ConsumerProtocol
	}
	old := knows < grant.SourceUseProtocol
	hold, now, b := knows < needs, s.cfg.Clock.Now(), string(brk)
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		if !hold {
			if hold, err = q.SourceTakenAtBroker(ctx, string(wsp), r.ID, &b, now); err != nil {
				return err
			}
		}
		if !hold || !old {
			return nil // an updated broker is told of the other one first; the next Sync tries again
		}
		return q.SourceAwaits(ctx, now, string(wsp), r.ID, r.UpdatedAt)
	})
	return hold, err
}

// syncOne tells the source's broker about it. silent are the brokers that let a proposal run out of time in this Sync: they aren't
// waited for again.
func (s *Sources) syncOne(ctx context.Context, t Tunnel, wsp core.WorkspaceID, r store.Source, silent map[core.BrokerID]bool, checks *sourceVisibility) (bool, error) {
	now := s.cfg.Clock.Now()
	remove := r.Sync == "remove"
	exp := now.Add(SourceLifetime)
	var brk core.BrokerID
	switch {
	case remove && r.BrokerID == nil:
		// No broker ever accepted it: nothing to tell.
		return true, s.synced(ctx, wsp, r, nil, r.Exp, "removed")
	case remove:
		brk = core.BrokerID(*r.BrokerID)
	default:
		b, err := t.Pick(ctx, wsp, core.ConnectionID(r.ConnectionID))
		if err != nil {
			return false, err
		}
		brk = b
		if hold, err := s.held(ctx, t, wsp, brk, r); hold || err != nil {
			return false, err
		}
	}
	if silent[brk] {
		return false, nil
	}
	obj, err := brokerlocal.Marshal(record(r, exp, remove))
	if err != nil {
		return false, err
	}
	if !remove {
		if visible, err := checks.check(ctx, s, wsp, r); err != nil || !visible {
			return false, err
		}
	}
	pctx, cancel := context.WithTimeout(ctx, s.timeout)
	out, err := t.Propose(pctx, wsp, brk, &brokerv1.ChangeProposal{ChangeId: ids.New(ids.PrefixChange), Object: obj,
		Kind: brokerv1.ChangeProposal_SOURCE, ConnectionId: r.ConnectionID})
	silent[brk] = err != nil && pctx.Err() != nil
	cancel()
	if err != nil {
		return false, err
	}
	switch {
	case remove:
		// Applied, or refused because the broker no longer has it: either way it polls no more. The broker id stays
		// (a removed source is never proposed again): its last PollSummary, sent after the removal, is still taken
		// from that broker (Intake.Summary).
		return true, s.synced(ctx, wsp, r, r.BrokerID, r.Exp, "removed")
	case out.GetStatus() == brokerlocal.OutcomeApplied || out.GetStatus() == brokerlocal.OutcomeClipped:
		if out.GetStatus() == brokerlocal.OutcomeClipped {
			if exp, err = clippedExp(r, exp, out.GetObject()); err != nil {
				return false, err
			}
		}
		status := r.Status
		if status == string(core.SourcePending) || status == string(core.SourceFailing) {
			status = string(core.SourceActive)
		}
		b := string(brk)
		return true, s.synced(ctx, wsp, r, &b, exp, status)
	default:
		code := trimCode(out.GetCode())
		err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			if err := q.SourceRefused(ctx, store.SourceRefusedParams{Reason: code, Now: now, WorkspaceID: string(wsp),
				ID: r.ID, Was: r.UpdatedAt, WasSync: r.Sync, WasStatus: r.Status}); err != nil {
				return err
			}
			if s.cfg.Audit == nil || r.Status == string(core.SourceFailing) {
				return nil // a retry refused again: the source was already failing
			}
			return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem,
				Event: core.EventSourceFailing, Time: now, Fields: map[string]any{"source": r.ID,
					"connection": r.ConnectionID, "watch_kind": r.Kind, "broker": string(brk), "reason": code}})
		})
		return true, err
	}
}

// clippedExp is the lifetime the broker stored for r, by its own clock, instead of the proposed one. After it the broker has
// dropped the source and ignores renewals, so a later time here would keep a source alive that nobody polls.
func clippedExp(r store.Source, proposed time.Time, object []byte) (time.Time, error) {
	rec, err := brokerlocal.DecodeSource(object)
	if err != nil || rec.ID != r.ID || rec.Removal() || rec.Exp > uint64(proposed.Unix()) { //nolint:gosec // a time after 1970
		return time.Time{}, errors.New("the broker clipped the source and answered with no record of it")
	}
	return time.Unix(int64(rec.Exp), 0), nil //nolint:gosec // at most proposed
}

func (s *Sources) synced(ctx context.Context, wsp core.WorkspaceID, r store.Source, brk *string, exp time.Time, status string) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		return q.SourceSynced(ctx, store.SourceSyncedParams{BrokerID: brk, Exp: exp, Status: status,
			Now: s.cfg.Clock.Now(), WorkspaceID: string(wsp), ID: r.ID, Was: r.UpdatedAt, WasSync: r.Sync, WasStatus: r.Status})
	})
}

// trimCode keeps a broker's refusal code short and printable (it is logged and stored).
func trimCode(c string) string {
	var b strings.Builder
	for _, r := range c {
		if b.Len() >= 64 {
			break
		}
		if r == '_' || r == '-' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "refused"
	}
	return b.String()
}

// Renew implements core.SourceManager: a SourceRenew (exp now + 24 h) for every live source a broker holds that wasn't
// renewed for RenewEvery. It does nothing in a workspace that may not be used. A
// source whose exp already passed has lapsed at its broker, which ignores renewals of it; it is proposed again.
// A source a broker refused more than RetryFailingAfter ago is proposed again too (its ceiling or broker may have
// changed); its watches pause after SourceFailingGrace (Watches.Enforce).
func (s *Sources) Renew(ctx context.Context, wsp core.WorkspaceID) error {
	began, may, err := s.cfg.InUse.Now(ctx, wsp)
	if !may {
		return err
	}
	now := s.cfg.Clock.Now()
	rerr := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		_, err := q.SourcesRetryFailing(ctx, now, string(wsp), now.Add(-RetryFailingAfter))
		return err
	})
	return errors.Join(rerr, s.renew(ctx, wsp, began.Stops, "", now.Add(SourceLifetime-RenewEvery)))
}

func (s *Sources) renew(ctx context.Context, wsp core.WorkspaceID, epoch int64, brk core.BrokerID, before time.Time) error {
	t := s.tun()
	if t == nil {
		return nil
	}
	var rows []store.Source
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		rows, err = q.SourcesToRenew(ctx, string(wsp), string(brk), before, epoch)
		return err
	}); err != nil {
		return err
	}
	now := s.cfg.Clock.Now()
	var errs []error
	checks := &sourceVisibility{}
	for _, r := range rows {
		if visible, err := checks.check(ctx, s, wsp, r); err != nil || !visible {
			continue
		}
		if !r.Exp.After(now) {
			errs = append(errs, s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
				return q.SourceSetState(ctx, store.SourceSetStateParams{Status: string(core.SourcePending), Reason: "lapsed",
					Repropose: true, Now: now, WorkspaceID: string(wsp), ID: r.ID})
			}))
			continue
		}
		exp := now.Add(SourceLifetime)
		rctx, cancel := context.WithTimeout(ctx, brokerTimeout)
		err := t.RenewSource(rctx, wsp, core.BrokerID(*r.BrokerID), &brokerv1.SourceRenew{SourceId: r.ID,
			ExpUnix: exp.Unix()})
		cancel()
		if err != nil {
			s.cfg.Log.DebugContext(ctx, "source renew", "source", r.ID, "err", err.Error())
			continue
		}
		errs = append(errs, s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			return q.SourceRenewed(ctx, exp, now, string(wsp), r.ID)
		}))
	}
	return errors.Join(append(errs, checks.errs...)...)
}

// BrokerUp implements core.SourceManager: when a broker that speaks the watch protocol connects, sources on the
// connections whose record it holds and that no broker accepted yet are proposed to it, and its own sources are
// renewed (lapsed ones proposed again). A broker without the watch protocol gets nothing, and one of a workspace that may
// not be used only the removals.
func (s *Sources) BrokerUp(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, watchProtocol uint32) error {
	if watchProtocol == 0 {
		return nil
	}
	began, may, err := s.cfg.InUse.Now(ctx, wsp)
	if !may {
		_, serr := s.Sync(ctx, wsp)
		return errors.Join(err, serr)
	}
	b := string(brk)
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		return q.SourcesOfBrokerConnections(ctx, s.cfg.Clock.Now(), string(wsp), &b)
	}); err != nil {
		return err
	}
	err = s.renew(ctx, wsp, began.Stops, brk, s.cfg.Clock.Now().Add(2*SourceLifetime)) // all of them
	_, serr := s.Sync(ctx, wsp)
	return errors.Join(err, serr)
}

// Round syncs the workspace's sources and renews those that are due. The gateway's background work runs it.
func (s *Sources) Round(ctx context.Context, wsp core.WorkspaceID) error {
	_, err := s.Sync(ctx, wsp)
	return errors.Join(err, s.Renew(ctx, wsp))
}
