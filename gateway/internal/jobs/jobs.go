// Package jobs runs the gateway's background work for every workspace (16 Background work): it knows the workspaces, runs
// each job for each of them when there is something to do, and keeps one workspace's failure to that workspace.
package jobs

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

const (
	// Idle is the longest a job leaves a workspace alone in which nothing happens and nothing is due. The rounds are spread
	// over its last quarter, so workspaces that started together don't stay together.
	Idle = time.Hour
	// listEvery is how often the workspaces are read again, for one another process made. listRetry comes after a failure.
	listEvery = time.Minute
	listRetry = 5 * time.Second
	// spreadOver is how long the first rounds of a starting gateway are spread over, at most: no workspace is Ready before.
	spreadOver = time.Minute
	// orphanAge is how old a directory row must be to be removed when its workspace doesn't exist.
	orphanAge = 24 * time.Hour

	defaultLimit    = 4
	defaultTimeout  = time.Minute
	defaultMaxPause = 5 * time.Minute
	minPause        = time.Second
	// overdueAfter is how long past its Timeout a round may go on before it counts as stuck.
	overdueAfter = 5 * time.Second
)

// Job is one kind of background work.
type Job struct {
	Name string
	// Run does what there is to do in one workspace. It returns how long until something is due there: 0 when nothing is,
	// and less when something was due already and still is, such as a proposal to a broker that is away. That is tried
	// again after pauses that grow like those of a failure, but isn't one.
	// It never runs twice at once for one workspace in this process; gateways that share a database are kept apart by the
	// job's own locks. Its error is logged with the workspace, so it must hold no content.
	// It must return when ctx ends. One that doesn't gives up its place among Limit and shows in Failing, but its workspace
	// gets no other round of the job until it returns, and Runner.Run doesn't end before that.
	Run func(ctx context.Context, wsp ids.WorkspaceID) (next time.Duration, err error)
	// Delay is how long a round waits after a Wake for more of them, and the shortest time between two rounds.
	Delay time.Duration
	// Active jobs also run after anything happened in the workspace (Happened).
	Active bool
	// Home jobs serve all workspaces in the round of the gateway's own: no other workspace has one, or waits for it (Ready).
	Home bool
	// Find returns the workspaces among all that have work nobody woke the job for. It is asked every FindEvery. Optional.
	Find      func(ctx context.Context, all []ids.WorkspaceID) ([]ids.WorkspaceID, error)
	FindEvery time.Duration
	// Limit is how many workspaces the job serves at once, Timeout ends one round, and MaxPause is the longest pause after
	// repeated failures. 0: 4, a minute, five minutes.
	Limit    int
	Timeout  time.Duration
	MaxPause time.Duration
}

// Partly is Run's error when only a part of its work failed. That counts and is logged like any failure, with the same pauses
// in between, but the job goes on after Next, which is as Run's, and can be woken. So Run leaves the part that failed alone
// itself for a while, and returns the error again until it has succeeded.
type Partly struct {
	Next time.Duration
	Err  error
}

func (p *Partly) Error() string { return p.Err.Error() }
func (p *Partly) Unwrap() error { return p.Err }

// Directory lists the workspaces. *store.Identity implements it.
type Directory interface {
	Workspaces(ctx context.Context) ([]ids.WorkspaceID, error)
	DropWorkspace(ctx context.Context, wsp ids.WorkspaceID, age time.Duration) (bool, error)
}

// Config configures a Runner. Home, Directory and Exists are required.
type Config struct {
	Home      ids.WorkspaceID // the gateway's own workspace, served whatever the directory says
	Directory Directory
	Exists    func(ctx context.Context, wsp ids.WorkspaceID) (bool, error) // store.WorkspaceExists
	Log       *slog.Logger
	// Readied runs when first rounds or recovery make a workspace ready. It must not block.
	Readied func(ids.WorkspaceID)
}

// Runner runs jobs. Its methods are safe for concurrent use.
type Runner struct {
	cfg   Config
	lanes []*lane
	list  chan struct{} // read the directory now

	mu     sync.Mutex
	known  map[ids.WorkspaceID]bool
	listed bool // the directory was read once
	// early holds, for each workspace that isn't known yet, the jobs something woke and when first: a gateway that starts serves
	// requests while it still looks through very many workspaces.
	early map[ids.WorkspaceID]map[*lane]time.Time
}

// New returns a Runner of jobs. It does nothing before Run.
func New(cfg Config, jobs ...Job) (*Runner, error) {
	if cfg.Home == "" || cfg.Directory == nil || cfg.Exists == nil {
		return nil, errors.New("jobs: Home, Directory and Exists are required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	r := &Runner{cfg: cfg, list: make(chan struct{}, 1), known: map[ids.WorkspaceID]bool{},
		early: map[ids.WorkspaceID]map[*lane]time.Time{}}
	for _, j := range jobs {
		if j.Name == "" || j.Run == nil || (j.Find != nil && j.FindEvery <= 0) || r.lane(j.Name) != nil {
			return nil, fmt.Errorf("jobs: job %q needs a name of its own, Run, and FindEvery with Find", j.Name)
		}
		if j.Limit <= 0 {
			j.Limit = defaultLimit
		}
		if j.Timeout <= 0 {
			j.Timeout = defaultTimeout
		}
		if j.MaxPause <= 0 {
			j.MaxPause = defaultMaxPause
		}
		r.lanes = append(r.lanes, &lane{readied: func(wsp ids.WorkspaceID) {
			if r.cfg.Readied != nil && r.Ready(wsp) == nil {
				r.cfg.Readied(wsp)
			}
		}, job: j, home: cfg.Home, log: cfg.Log, items: map[ids.WorkspaceID]*item{}, kick: make(chan struct{}, 1)})
	}
	return r, nil
}

// Run serves every workspace until ctx ends, and returns when the last round has.
func (r *Runner) Run(ctx context.Context) {
	r.add(r.cfg.Home, false)
	var wg sync.WaitGroup
	wg.Go(func() { r.follow(ctx) })
	for _, l := range r.lanes {
		wg.Go(func() { l.serve(ctx) })
		if l.job.Find != nil {
			wg.Go(func() { r.find(ctx, l) })
		}
	}
	wg.Wait()
}

// Wake makes the job run for wsp soon. It is cheap and never waits: it is called after every commit that leaves work.
func (r *Runner) Wake(job string, wsp ids.WorkspaceID) {
	if l := r.lane(job); l != nil && !l.wake(wsp) {
		r.wokenEarly(wsp, l)
	}
}

// Happened makes every Active job run for wsp within its Delay. The audit log reports each entry here: what changes a
// workspace is audited, so a job needs a Wake or a due time only for what isn't.
func (r *Runner) Happened(wsp ids.WorkspaceID) {
	var missed []*lane
	for _, l := range r.lanes {
		if l.job.Active && !l.wake(wsp) {
			missed = append(missed, l)
		}
	}
	if len(missed) > 0 {
		r.wokenEarly(wsp, missed...)
	}
}

// wokenEarly keeps a wake for a workspace the lanes didn't know, until it is added, and has the directory read.
func (r *Runner) wokenEarly(wsp ids.WorkspaceID, lanes ...*lane) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range lanes {
		if r.known[wsp] { // added meanwhile
			l.wake(wsp)
			continue
		}
		if r.early[wsp] == nil {
			r.early[wsp] = map[*lane]time.Time{}
		}
		if r.early[wsp][l].IsZero() {
			r.early[wsp][l] = time.Now()
		}
	}
	r.Created()
}

// Created tells the runner that a workspace was made, so it isn't found only at the next look into the directory.
func (r *Runner) Created() { signal(r.list) }

// NotReady is Ready's error: a job that hasn't done a round for the workspace yet, or that failed there the last Failures times in a
// row or is stuck.
type NotReady struct {
	Job      string
	Since    time.Time
	Failures int
}

func (n *NotReady) Error() string {
	if n.Failures > 0 {
		return fmt.Sprintf("jobs: %s has failed there %d times in a row", n.Job, n.Failures)
	}
	return fmt.Sprintf("jobs: %s has done no round there yet", n.Job)
}

// Ready returns nil once every job that has rounds for wsp has done one and none is failing there: its background work runs (37
// Several workspaces). Until then it is a NotReady for one that is missing, a failing one first.
func (r *Runner) Ready(wsp ids.WorkspaceID) error {
	var first *NotReady
	for _, l := range r.lanes {
		if n := l.missing(wsp); n != nil && (first == nil || first.Failures == 0 && n.Failures > 0) {
			first = n
		}
	}
	if first == nil {
		return nil
	}
	if !r.knows(wsp) {
		r.Created()
	}
	return first
}

// Failure is a job that failed the last Times times in a row or is stuck, in Workspace, or in its search for work when that is empty.
type Failure struct {
	Job       string
	Workspace ids.WorkspaceID
	Times     int
	Since     time.Time
	Stuck     bool // a round goes on although its time is over
}

// Failing returns the jobs that are failing now.
func (r *Runner) Failing() []Failure {
	var out []Failure
	for _, l := range r.lanes {
		out = l.failing(out)
	}
	return out
}

// failingFrom is how many failures in a row Health reports: one or two are a passing trouble.
const failingFrom = 3

// Health returns an error while a job keeps failing somewhere, for the gateway's readiness. Its text is public, so it names
// neither; the log does (state.done).
func (r *Runner) Health(context.Context) error {
	n := 0
	for _, f := range r.Failing() {
		if f.Stuck || f.Times >= failingFrom {
			n++
		}
	}
	if n > 0 {
		return fmt.Errorf("background work keeps failing in %d places; the log names them", n)
	}
	return nil
}

func (r *Runner) lane(job string) *lane {
	for _, l := range r.lanes {
		if l.job.Name == job {
			return l
		}
	}
	return nil
}

// follow keeps the workspaces in line with the directory.
func (r *Runner) follow(ctx context.Context) {
	for {
		wait := listEvery
		if err := r.refresh(ctx); err != nil && ctx.Err() == nil {
			r.cfg.Log.WarnContext(ctx, "background work: the workspaces can't all be read", "err", err.Error())
			wait = listRetry
		}
		if !sleep(ctx, wait, r.list) {
			return
		}
	}
}

// refresh adds the workspaces new in the directory, those something woke first, and drops those that left it. One that doesn't exist
// gets no round, and its row goes once it is old enough. An error leaves the others served.
func (r *Runner) refresh(ctx context.Context) error {
	began := time.Now()
	listed, err := r.cfg.Directory.Workspaces(ctx)
	if err != nil {
		return err
	}
	left := map[ids.WorkspaceID]bool{} // still to be looked at
	for _, wsp := range listed {
		left[wsp] = true
	}
	var errs []error
	admit := func(wsp ids.WorkspaceID) {
		if !left[wsp] {
			return
		}
		delete(left, wsp)
		if r.knows(wsp) {
			return
		}
		ok, err := r.cfg.Exists(ctx, wsp)
		if err == nil && !ok {
			_, err = r.cfg.Directory.DropWorkspace(ctx, wsp, orphanAge)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", wsp, err))
		}
		if ok {
			r.add(wsp, !r.listed)
		}
	}
	for _, wsp := range listed {
		for _, woken := range r.awaited() {
			admit(woken)
		}
		admit(wsp)
	}
	r.listed = true
	keep := map[ids.WorkspaceID]bool{r.cfg.Home: true}
	for _, wsp := range listed {
		keep[wsp] = true
	}
	for _, wsp := range r.workspaces() {
		if !keep[wsp] {
			r.remove(wsp)
		}
	}
	if len(errs) == 0 {
		r.forgetEarly(began)
	}
	return errors.Join(errs...)
}

// awaited returns the workspaces something woke that aren't known yet.
func (r *Runner) awaited() []ids.WorkspaceID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Collect(maps.Keys(r.early))
}

// forgetEarly drops the wakes from before a complete look into the directory that found no such workspace, or they would pile up.
func (r *Runner) forgetEarly(before time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for wsp, lanes := range r.early {
		maps.DeleteFunc(lanes, func(_ *lane, at time.Time) bool { return at.Before(before) })
		if len(lanes) == 0 {
			delete(r.early, wsp)
		}
	}
}

func (r *Runner) knows(wsp ids.WorkspaceID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.known[wsp]
}

func (r *Runner) workspaces() []ids.WorkspaceID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Collect(maps.Keys(r.known))
}

// add starts the jobs for wsp: at once, or each within its Delay and spreadOver when a gateway starts and has them all to do. A job
// that was woken for it before keeps its place ahead.
func (r *Runner) add(wsp ids.WorkspaceID, spread bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.known[wsp] = true
	for _, l := range r.lanes {
		at := time.Now()
		if spread {
			at = at.Add(share(wsp, min(l.job.Delay, spreadOver)))
		}
		l.add(wsp, at, r.early[wsp][l])
	}
	delete(r.early, wsp)
}

func (r *Runner) remove(wsp ids.WorkspaceID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.known, wsp)
	for _, l := range r.lanes {
		l.remove(wsp)
	}
}

// find looks for work nobody announced. What an Active job finds is something another process did there, so it counts as
// happened; any other job finds work of its own only, perhaps the same again and again.
func (r *Runner) find(ctx context.Context, l *lane) {
	for sleep(ctx, l.job.FindEvery, nil) {
		var with []ids.WorkspaceID
		err := l.guard(ctx, "", &l.searching, func() {}, func(ctx context.Context) (err error) {
			with, err = l.job.Find(ctx, r.workspaces())
			return err
		})
		if ctx.Err() != nil {
			return
		}
		l.mu.Lock()
		l.searching.done(l, "", err)
		l.mu.Unlock()
		for _, wsp := range with {
			l.wake(wsp)
			if l.job.Active {
				r.Happened(wsp)
			}
		}
	}
}

// lane is one job with its workspaces. Those something woke wait in a queue of their own, so that they don't stand behind every
// first round of a gateway that starts with very many workspaces.
type lane struct {
	readied func(ids.WorkspaceID)
	job     Job
	home    ids.WorkspaceID
	log     *slog.Logger
	kick    chan struct{} // the next round may be an earlier one

	mu        sync.Mutex
	items     map[ids.WorkspaceID]*item
	order     order // the one whose round comes first on top, as in woken
	woken     order
	yield     bool // the next round is one of order, if one is due there: the last was one of woken
	busy      int
	searching state // of Find
}

// state is how a job fares in one place.
type state struct {
	fails  int
	since  time.Time
	again  time.Time // when the pause after the last failure that was counted is over
	partly bool      // the last round failed only in part
	stuck  bool      // it goes on although its time is over
}

// done records a round's outcome, logs a failure or its end, and returns the pause before the next try, 0 after a success.
// The caller holds l.mu.
func (s *state) done(l *lane, wsp ids.WorkspaceID, err error) time.Duration {
	if err == nil {
		if s.fails > 0 {
			l.log.Info("background work runs again", "job", l.job.Name, "workspace", string(wsp), "failures", s.fails)
		}
		*s = state{}
		return 0
	}
	var p *Partly
	if s.partly = errors.As(err, &p); s.partly && s.fails > 0 && time.Now().Before(s.again) {
		s.stuck = false
		return time.Until(s.again)
	}
	if s.fails == 0 {
		s.since = time.Now()
	}
	s.fails++
	s.stuck = false
	pause := min(minPause<<min(s.fails-1, 20), l.job.MaxPause)
	s.again = time.Now().Add(pause)
	l.log.Warn("background work failed", "job", l.job.Name, "workspace", string(wsp), "failures", s.fails, "again_in", pause,
		"err", err.Error())
	return pause
}

type item struct {
	wsp     ids.WorkspaceID
	at      time.Time // of its next round
	pos     int       // in its queue, -1 while its round runs
	ahead   bool      // its queue is lane.woken
	woken   bool      // while its round ran
	added   time.Time
	served  bool // it had a round without an error
	left    int  // rounds in a row that left something due
	removed bool
	state
}

// queue is where it waits.
func (l *lane) queue(it *item) *order {
	if it.ahead {
		return &l.woken
	}
	return &l.order
}

// due takes the item whose round is next off its queue, or returns how long until there is one. While both queues have one that is
// due, they take turns: constant waking leaves every second round to the others.
func (l *lane) due() (*item, time.Duration) {
	first, second := &l.woken, &l.order
	if l.yield {
		first, second = second, first
	}
	wait := Idle
	for _, q := range []*order{first, second} {
		if len(*q) == 0 {
			continue
		}
		in := time.Until((*q)[0].at)
		if in <= 0 {
			l.yield = q == &l.woken
			return heap.Pop(q).(*item), 0
		}
		wait = min(wait, in)
	}
	return nil, wait
}

// serve starts each round when its time has come, at most Limit at once.
func (l *lane) serve(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for ctx.Err() == nil {
		wait := Idle
		l.mu.Lock()
		for l.busy < l.job.Limit {
			var it *item
			if it, wait = l.due(); it == nil {
				break
			}
			it.woken = false
			l.busy++
			wg.Go(func() { l.round(ctx, it) })
			wait = Idle
		}
		l.mu.Unlock()
		if !sleep(ctx, wait, l.kick) {
			return
		}
	}
}

func (l *lane) round(ctx context.Context, it *item) {
	var next time.Duration
	held := true // its place among Limit
	leave := func() {
		if held {
			held = false
			l.busy--
			signal(l.kick)
		}
	}
	err := l.guard(ctx, it.wsp, &it.state, leave, func(ctx context.Context) (err error) {
		next, err = l.job.Run(ctx, it.wsp)
		return err
	})
	l.mu.Lock()
	notify := false
	defer func() {
		l.mu.Unlock()
		if notify && l.readied != nil {
			l.readied(it.wsp)
		}
	}()
	leave()
	defer signal(l.kick)
	if it.removed || ctx.Err() != nil { // a gateway that stops hasn't failed
		return
	}
	notify = err == nil && (!it.served || it.fails > 0)
	var p *Partly
	it.ahead = false
	switch pause := it.done(l, it.wsp, err); {
	case err != nil && !errors.As(err, &p):
		next = pause // however often it is woken
	default:
		if p != nil {
			next = p.Next
		} else {
			it.served = true
		}
		if next < 0 {
			next = min(max(l.job.Delay, minPause)<<min(it.left, 20), max(l.job.Delay, l.job.MaxPause))
			it.left++
		} else {
			it.left = 0
			if next == 0 || next > Idle {
				next = Idle - share(it.wsp, Idle/4)
			}
			next = max(next, l.job.Delay)
		}
		if p != nil {
			next = min(next, pause)
		}
		if it.woken {
			next, it.ahead = l.job.Delay, true
		}
	}
	it.at = time.Now().Add(next)
	heap.Push(l.queue(it), it)
}

// share is wsp's own time within d, so that workspaces are spread over it.
func share(wsp ids.WorkspaceID, d time.Duration) time.Duration {
	h := fnv.New32a()
	_, _ = h.Write([]byte(wsp))
	return d / 1000 * time.Duration(h.Sum32()%1000)
}

// guard runs fn within the job's time and turns a panic into an error that doesn't repeat it. If fn goes on after its time,
// it marks s as stuck and calls overdue, under l.mu.
func (l *lane) guard(ctx context.Context, wsp ids.WorkspaceID, s *state, overdue func(), fn func(ctx context.Context) error) (err error) {
	ctx, cancel := context.WithTimeout(ctx, l.job.Timeout)
	defer cancel()
	over, began := false, time.Now()
	t := time.AfterFunc(l.job.Timeout+overdueAfter, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if over {
			return
		}
		if s.stuck = true; s.fails == 0 {
			s.since = began
		}
		l.log.Error("background work doesn't stop", "job", l.job.Name, "workspace", string(wsp), "since", began)
		overdue()
	})
	defer func() {
		t.Stop()
		l.mu.Lock()
		defer l.mu.Unlock()
		over = true
	}()
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panicked with a %T", v)
		}
	}()
	return fn(ctx)
}

// passes reports that the lane has no rounds for wsp, because the home workspace's serve it.
func (l *lane) passes(wsp ids.WorkspaceID) bool { return l.job.Home && wsp != l.home }

// add queues wsp's first round for at. woken is when something woke the job for it before, or zero.
func (l *lane) add(wsp ids.WorkspaceID, at, woken time.Time) {
	if l.passes(wsp) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.items[wsp] == nil {
		it := &item{wsp: wsp, at: at, added: time.Now(), ahead: !woken.IsZero()}
		if by := woken.Add(l.job.Delay); it.ahead && by.Before(at) {
			it.at = by
		}
		l.items[wsp] = it
		heap.Push(l.queue(it), it)
		signal(l.kick)
	}
}

func (l *lane) remove(wsp ids.WorkspaceID) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if it := l.items[wsp]; it != nil {
		it.removed = true
		if it.pos >= 0 {
			heap.Remove(l.queue(it), it.pos)
		}
		delete(l.items, wsp)
	}
}

// wake brings wsp's next round forward, and ahead of those nothing woke, unless it waits after a failure of the whole round. It
// reports whether the lane knows wsp.
func (l *lane) wake(wsp ids.WorkspaceID) bool {
	if l.passes(wsp) {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	it := l.items[wsp]
	switch {
	case it == nil:
		return false
	case it.pos < 0:
		it.woken = true
	case it.fails == 0 || it.partly:
		at := time.Now().Add(l.job.Delay)
		if it.ahead && !at.Before(it.at) {
			break
		}
		heap.Remove(l.queue(it), it.pos)
		it.ahead = true
		if at.Before(it.at) {
			it.at = at
		}
		if heap.Push(&l.woken, it); it.pos == 0 {
			signal(l.kick)
		}
	}
	return true
}

func (l *lane) missing(wsp ids.WorkspaceID) *NotReady {
	if l.passes(wsp) {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	switch it := l.items[wsp]; {
	case it == nil:
		return &NotReady{Job: l.job.Name, Since: time.Now()}
	case it.fails > 0 || it.stuck:
		return &NotReady{Job: l.job.Name, Since: it.since, Failures: max(it.fails, 1)}
	case !it.served:
		return &NotReady{Job: l.job.Name, Since: it.added}
	}
	return nil
}

func (l *lane) failing(out []Failure) []Failure {
	l.mu.Lock()
	defer l.mu.Unlock()
	add := func(wsp ids.WorkspaceID, s state) {
		if s.fails > 0 || s.stuck {
			out = append(out, Failure{Job: l.job.Name, Workspace: wsp, Times: s.fails, Since: s.since, Stuck: s.stuck})
		}
	}
	add("", l.searching)
	for _, it := range l.items {
		add(it.wsp, it.state)
	}
	return out
}

// order is a heap of the items that wait, by time.
type order []*item

func (o order) Len() int           { return len(o) }
func (o order) Less(i, j int) bool { return o[i].at.Before(o[j].at) }
func (o order) Swap(i, j int)      { o[i], o[j] = o[j], o[i]; o[i].pos, o[j].pos = i, j }
func (o *order) Push(x any)        { it := x.(*item); it.pos = len(*o); *o = append(*o, it) }
func (o *order) Pop() any {
	old := *o
	it := old[len(old)-1]
	old[len(old)-1], *o, it.pos = nil, old[:len(old)-1], -1
	return it
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// sleep waits for d or early, and reports whether ctx still lasts.
func sleep(ctx context.Context, d time.Duration, early <-chan struct{}) bool {
	t := time.NewTimer(max(d, 0))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-early:
	case <-t.C:
	}
	return ctx.Err() == nil
}
