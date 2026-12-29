package apps

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/appclient"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/pkg/latency"
)

// Poll budgets (23 Cadence, budgets and backoff), on an installation of its own so its faults and
// backlog touch nothing else:
//
//   - a poll storm keeps to the poll share and doesn't delay calls: a backlog of 500 changes, served in pages of 10,
//     makes every poll of seven github sources on one connection page through the issues it missed, drawing on the
//     rate group the app's calls use, whose burst the broker holds at budgetBurst (KELSO_E2E_RATE_GROUPS) so the
//     storm reaches both the poll share and the calls' reserve. The sources ask for more than the share, and their
//     requests stay within it. The calls meanwhile are never refused and take no longer than they did with no storm
//     (plus a margin), because polls only use the share left to them and a call never waits behind a poll. Each
//     github call is timed against a control call made right after it on a connection with no storm (pairedCall),
//     so the load of the host (the storm's own batches, other tests, the race detector) slows both and cancels
//     out, where a wait in the github rate group shows in the difference. The storm is shown by the sources' own
//     requests (the issue list route, paged), never by the app's calls, and the same guard holds no storm in the
//     window before the backlog (a negative control);
//   - a call never waits behind a poll in flight: with a poll's later page held at the fake, a call is served;
//   - a poll never takes the calls' reserve: while calls keep the group's bucket below the reserve (and a poll's
//     request), the source doesn't poll, though its backlog has it due every min_s, until the poll would miss its
//     cap;
//   - Retry-After is honoured: a 429 with a Retry-After longer than any backoff the broker picks on its own holds the
//     source's next poll back that long;
//   - a revoked app's watches stop: once the user revokes the app, its jira source polls no more, while another
//     app's jira source on the same connection keeps polling (a positive control), and the admin sees the revoked
//     app's watch paused.

// request is one request a fake received, and when the fake received it.
type request struct {
	at time.Time
	r  fakes.Recorded
}

// requestLog collects a fake host's requests by sampling the fakes' request log. Each is timed by the fake as it
// received it (fakes.Recorded.At), not when the sampling saw it: on a loaded host the sampler runs late, and a poll
// timed late by it looked as if it came after calls that were made after it.
type requestLog struct {
	mu   sync.Mutex
	reqs []request // the matching requests, in order
	stop func()
}

// watchRequests samples host's requests that match every 50 ms until the log is stopped.
func (e *Env) watchRequests(host string, match func(fakes.Recorded) bool) *requestLog {
	l := &requestLog{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	l.stop = func() { cancel(); <-done }
	seen := len(e.S.Fakes.Requests(host))
	go func() {
		defer close(done)
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				all := e.S.Fakes.Requests(host)
				l.mu.Lock()
				for ; seen < len(all); seen++ {
					if match(all[seen]) {
						l.reqs = append(l.reqs, request{at: all[seen].At, r: all[seen]})
					}
				}
				l.mu.Unlock()
			}
		}
	}()
	return l
}

// between returns the requests seen at or after from and before to (zero: no end).
func (l *requestLog) between(from, to time.Time) []request {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []request
	for _, q := range l.reqs {
		if !q.at.Before(from) && (to.IsZero() || q.at.Before(to)) {
			out = append(out, q)
		}
	}
	return out
}

// since returns the times of the requests seen at or after t.
func (l *requestLog) since(t time.Time) []time.Time {
	var out []time.Time
	for _, q := range l.between(t, time.Time{}) {
		out = append(out, q.at)
	}
	return out
}

// waitNext waits for the first request at or after t, up to d.
func (l *requestLog) waitNext(t time.Time, d time.Duration) (time.Time, bool) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ts := l.since(t); len(ts) > 0 {
			return ts[0], true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return time.Time{}, false
}

// burstEnd waits until the requests that follow the one at start (each within a second of the one before: one
// poll's pages) have stopped for a second, and returns the time of the last of them.
func (l *requestLog) burstEnd(start time.Time) time.Time {
	end := start
	for {
		next := end
		for _, t := range l.since(end) {
			if t.Sub(next) > time.Second {
				break
			}
			next = t
		}
		if next.Equal(end) && time.Since(end) > time.Second {
			return end
		}
		end = next
		time.Sleep(100 * time.Millisecond)
	}
}

// callOnce makes one github call as the app: ok when it was served; a refusal (rate_limited) is an error.
func callOnce(ctx context.Context, app *exampleapp.App, con string) (bool, error) {
	r, err := app.Op(ctx, con, "github.issue.get",
		map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo, "number": fakes.GitHubIssuePlain})
	return err == nil && r.Status == http.StatusOK, err
}

// groupRefused reports whether err is the github rate group's refusal of a call: rate_limited with the wait until
// the call would fit (retry_after). The connection's concurrency (4 in the test stack, ceiling.Limiter, checked
// before the group) and the broker's in-flight cap refuse with rate_limited too, but with no wait, and while the
// group's bucket may still hold most of its burst.
func groupRefused(err error) bool {
	var pe *appclient.ProblemError
	return errors.As(err, &pe) && pe.Code == "rate_limited" && pe.RetryAfter != nil
}

// drained is when the github rate group refused a call: the broker refused it at some moment between sent and back,
// with less than one request in the group's bucket.
type drained struct {
	sent, back time.Time // when the refused call was sent, and when its refusal came back
}

// drainGroup calls side by side until the github rate group refuses one (groupRefused); deadline bounds it. A call
// the connection's concurrency refused is sent again: taken for the group's refusal, it would put the drain where the
// bucket may still hold requests, and the reckoning below assumes it held under one. spent are the calls sent after
// the refusal came back and served, at the time each returned.
func drainGroup(ctx context.Context, app *exampleapp.App, con string, deadline time.Time) (drained, []time.Time, error) {
	const callers = 8
	var (
		mu     sync.Mutex
		d      drained
		spent  []time.Time
		failed error
	)
	done := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return !d.back.IsZero() || failed != nil
	}
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !done() && time.Now().Before(deadline) {
				sent := time.Now()
				mu.Lock()
				after := !d.back.IsZero() // a call sent before the refusal came back may have been served before it
				mu.Unlock()
				ok, err := callOnce(ctx, app, con)
				now := time.Now()
				mu.Lock()
				switch {
				case groupRefused(err):
					if d.back.IsZero() {
						d = drained{sent: sent, back: now}
					}
				case err != nil && strings.Contains(err.Error(), "rate_limited"): // the concurrency's: call again
				case !ok:
					if failed == nil {
						failed = fmt.Errorf("a call draining the github rate group: %w", err)
					}
				case after:
					spent = append(spent, now)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	switch {
	case failed != nil:
		return drained{}, nil, failed
	case d.back.IsZero():
		return drained{}, nil, errors.New("the calls never drained the github rate group")
	}
	return d, spent, nil
}

// The poll storm. TestPollBudgets' installation runs its broker with github's core burst at budgetBurst requests
// (KELSO_E2E_RATE_GROUPS, a kelso_e2e hook): the first-party 300 is more than a storm in a test's minutes can spend,
// so neither the calls' reserve nor the poll share would gate a poll. The rate and the poll share stay github's.
const (
	budgetBurst   = 12
	groupRPS      = 1.38              // github core's rate
	pollShareRPS  = groupRPS / 2      // the polls' share of it (poll_share 0.5)
	reserveTokens = budgetBurst / 2.0 // the calls' reserve: (1 − poll share) × burst
	stormBacklog  = 500               // issues: 50 pages of 10 for each source
	stormSources  = 7                 // github issue sources on the one connection during the storm
	stormCalls    = 30                // paired calls under the storm, one each 2 s or so
	// requests past the share: a poll of each source in hand (one request each), the last poll's requests past the one
	// it reserved (up to 10) and the sampling at the window's ends (2)
	stormSlack    = stormSources + 12
	heldPollWait  = 20 * time.Second       // how long a call may take while a poll's page is held
	starveEvery   = 750 * time.Millisecond // a call each, while the group is kept drained: a little under its rate
	reserveWindow = 40 * time.Second       // from the source's last poll: past its next due one (min_s, 30 s)
	reserveSlack  = 1.5                    // requests of error in the bucket's reckoning (call and sample times)
	// pollOverhead is how much longer the broker times a poll than the fake sees its pages take: preparing the poll
	// before its first request and screening what it got after its last.
	pollOverhead = 3 * time.Second
)

// sourceMinS is the app's github source's min_s, at which it polls while its backlog lasts, and schedJitterPct the
// scheduler's jitter on it in percent (watch.Jitter).
const (
	sourceMinS     = 30 * time.Second
	schedJitterPct = 10
)

// sourceCap is the app's github source's cap: it watches issue.updated, whose class is comment's.
var sourceCap, _ = latency.Cap(latency.Comment)

// poll is one poll of a source as the fake saw it: its first request and its last page.
type poll struct{ start, end time.Time }

// pollGap separates one poll's requests from the next poll's: a poll sends its pages one after another as each is
// answered, and the source's next poll comes min_s (30 s) later, less the jitter. (Page numbers don't separate them:
// a poll stops after the spec's pages a poll, and the next one goes on from the page after.)
const pollGap = 10 * time.Second

// pollsOf groups a source's requests into polls (pollGap).
func pollsOf(reqs []request) []poll {
	var out []poll
	for _, q := range reqs {
		if len(out) == 0 || q.at.Sub(out[len(out)-1].end) > pollGap {
			out = append(out, poll{start: q.at, end: q.at})
			continue
		}
		out[len(out)-1].end = q.at
	}
	return out
}

// issueListPolls matches the github issue source's polls: GET of the repository's issue list, never an issue of it
// (the app's github.issue.get is /issues/1).
func issueListPolls(r fakes.Recorded) bool {
	return r.Method == http.MethodGet && r.Path == "/repos/"+fakes.GitHubOrg+"/"+fakes.GitHubRepo+"/issues"
}

// anyIssueListPolls matches the polls of every github issue source: GET of any repository's issue list.
func anyIssueListPolls(r fakes.Recorded) bool {
	rest, ok := strings.CutPrefix(r.Path, "/repos/"+fakes.GitHubOrg+"/")
	return ok && r.Method == http.MethodGet && strings.Count(rest, "/") == 1 && strings.HasSuffix(rest, "/issues")
}

// stormShown reports whether the source's requests in a window show a poll storm: polls paging through a backlog
// (page 2 and later of the issue list) at least stormPages times.
func stormShown(reqs []request) (paged int, ok bool) {
	for _, q := range reqs {
		v, _ := url.ParseQuery(q.r.Query)
		if p, _ := strconv.Atoi(v.Get("page")); p >= 2 {
			paged++
		}
	}
	return paged, paged >= stormPages
}

// stormPages is how many later pages show the storm: the backlog is 50 pages of 10 for each source, which polls
// drawing on the poll share page through at up to 10 pages a poll; with no backlog there are none.
const stormPages = 5

// callMargin is how much more the median call under the storm may take, over its control call, than the median
// call with no storm did: far less than the wait for one token of the poll share (1/0.69 s on github's core
// group). The storm drains the polls' share for its whole window, so calls that queued behind polls would wait on
// most calls, not on one, and move the median; a single call slowed by the host is a scheduling outlier, which the
// median doesn't see (the slowest is logged).
const callMargin = 750 * time.Millisecond

// median returns the median of ds (the upper one of an even count); ds is sorted in place.
func median(ds []time.Duration) time.Duration {
	slices.Sort(ds)
	return ds[len(ds)/2]
}

// jqlProject matches the jira issue source's polls of one project.
func jqlProject(project string) func(fakes.Recorded) bool {
	return func(r fakes.Recorded) bool {
		v, _ := url.ParseQuery(r.Query)
		return strings.HasSuffix(r.Path, "/search/jql") && strings.HasPrefix(v.Get("jql"), "project = "+project+" ")
	}
}

func TestPollBudgets(t *testing.T) {
	t.Parallel()
	env := New(t, Options{RateGroups: fmt.Sprintf("github/core=%d", budgetBurst)})
	ctx := context.Background()

	t.Run("storm and Retry-After", func(t *testing.T) {
		t.Parallel()
		gh := ServiceNamed(t, "github")
		app := env.App(t, "Busy app", AppOptions{})
		sub, err := app.CreateSubscription(ctx, "app")
		if err != nil {
			t.Fatal(err)
		}
		polls := env.watchRequests(fakes.HostGitHubAPI, issueListPolls)
		t.Cleanup(polls.stop)
		if _, err := app.Watch(ctx, sub.Id, env.Conn(gh), gh.Kind, gh.Args, gh.Events); err != nil {
			t.Fatal(err)
		}
		stop := app.Start(sub.Id, exampleapp.LongPoll)
		t.Cleanup(func() { _ = stop() })
		if _, ok := polls.waitNext(time.Time{}, time.Minute); !ok {
			t.Fatal("the github source never polled")
		}

		gl := ServiceNamed(t, "gitlab")
		timed := func(con, op string, in map[string]any) time.Duration {
			start := time.Now()
			r, err := app.Op(ctx, con, op, in)
			if err != nil || r.Status != http.StatusOK {
				t.Fatalf("%s: %v %s", op, err, r.Raw) // a call the rate group refused (rate_limited) ends here
			}
			return time.Since(start)
		}
		// pairedCall times the github call and then a control call on the gitlab connection, whose rate group no
		// poll storm touches, over the same path (the app, the gateway, the tunnel, the broker, a fake): it
		// returns the github call's time and how much longer it took than the control.
		pairedCall := func() (took, over time.Duration) {
			took = timed(env.Conn(gh), "github.issue.get",
				map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo, "number": fakes.GitHubIssuePlain})
			control := timed(env.Conn(gl), "gitlab.project.get", map[string]any{"project": fakes.GitLabProject})
			return took, took - control
		}
		// Calls at one per 2 s stay inside the calls' half of the group (0.69 rps).
		var quiet []time.Duration
		quietFrom := time.Now()
		for range 6 {
			_, over := pairedCall()
			quiet = append(quiet, over)
			time.Sleep(2 * time.Second)
		}
		// The negative control: with no backlog, the guard sees no storm (and the app's calls never count).
		if paged, ok := stormShown(polls.between(quietFrom, time.Time{})); ok || paged != 0 {
			t.Fatalf("the storm guard saw %d paged polls with no backlog", paged)
		}

		// The backlog, in pages of ten issues (the fake's cap, whatever per_page asks): every poll from now on pages
		// through up to ten of them. Six more sources on the same connection watch repositories of their own with
		// backlogs of their own (watches of one user with the same arguments would share one source), so together
		// the seven ask for far more than the poll share (each polls every min_s, 30 s, after a change): the poll
		// budget, not the cadence, sets how fast they page.
		env.S.Fakes.GitHub.SetIssuePage(10)
		t.Cleanup(func() { env.S.Fakes.GitHub.SetIssuePage(0) })
		at := env.Now()
		var cs []fakes.Change
		for i := range stormBacklog {
			cs = append(cs, gh.Change(at, 2000+i, fmt.Sprintf("app-storm-%d", i)))
		}
		for r := range stormSources - 1 {
			repo := fmt.Sprintf("storm-%d", r)
			env.S.Fakes.GitHub.AddRepo(repo)
			for i := range stormBacklog {
				cs = append(cs, fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: fakes.GitHubOrg + "/" + repo,
					ID: strconv.Itoa(1 + i), Data: map[string]any{"title": fmt.Sprintf("app-storm-%d-%d", r, i)}})
			}
		}
		stormPolls := env.watchRequests(fakes.HostGitHubAPI, anyIssueListPolls)
		t.Cleanup(stormPolls.stop)
		env.Script(gh).At(cs...)
		var extra []string
		for r := range stormSources - 1 {
			w, err := app.Watch(ctx, sub.Id, env.Conn(gh), gh.Kind,
				map[string]any{"owner": fakes.GitHubOrg, "name": fmt.Sprintf("storm-%d", r)}, gh.Events)
			if err != nil {
				t.Fatal(err)
			}
			extra = append(extra, w.Id)
		}
		deleteExtra := func() {
			for _, id := range extra {
				_ = app.Do(context.Background(), http.MethodDelete, "/v1/watches/"+url.PathEscape(id), nil, nil)
			}
			extra = nil
		}
		t.Cleanup(deleteExtra)
		// The storm starts with the app's source's next poll (the new sources poll at once). A new source's first
		// poll reports nothing (start_s), so each quiet poll before the backlog doubled the app's source's interval
		// (never past max_s, 294 s): measure from its first poll that sees the backlog, not from the moment it was
		// made.
		stormFrom, ok := polls.waitNext(time.Now(), 6*time.Minute)
		if !ok {
			t.Fatal("the github source never polled after the backlog")
		}

		// The storm against the calls: paired calls as before the backlog, and the poll requests of the window.
		var stormed []time.Duration
		var worst time.Duration
		for range stormCalls {
			took, over := pairedCall()
			worst = max(worst, took)
			stormed = append(stormed, over)
			time.Sleep(2 * time.Second)
		}
		stormTo := time.Now()
		storm := stormPolls.between(stormFrom, stormTo)
		paged, ok := stormShown(storm)
		base, under := median(quiet), median(stormed)
		window := stormTo.Sub(stormFrom)
		share := pollShareRPS * window.Seconds()
		t.Logf("github calls over their control: median %v with no storm, %v under %d poll requests (%d later pages) "+
			"in %v (the poll share allows %.0f); the slowest github call under the storm %v", base.Round(time.Millisecond),
			under.Round(time.Millisecond), len(storm), paged, window.Round(time.Second), share, worst.Round(time.Millisecond))
		if !ok {
			t.Fatalf("only %d later pages of the issue list during the storm (want %d): no storm to measure", paged, stormPages)
		}
		// The share: polls draw on their own budget at the poll share of the group's rate (half of 1.38 rps), with
		// one poll of each source in hand and the requests of a poll past what it reserved as debt; the seven sources
		// ask for more, so the budget is what holds them.
		if float64(len(storm)) > share+stormSlack {
			t.Errorf("%d poll requests in %v of storm, more than the poll share's %.0f + %d: polls took more than their "+
				"share of the rate group", len(storm), window.Round(time.Second), share, stormSlack)
		}
		if float64(len(storm)) < share/2 {
			t.Errorf("only %d poll requests in %v of storm, under half the poll share's %.0f: the storm didn't press on "+
				"the budget", len(storm), window.Round(time.Second), share)
		}
		if under > base+callMargin {
			t.Errorf("under the poll storm the github calls took a median %v over their control calls, more than the %v "+
				"with no storm + %v: calls waited behind polls", under, base, callMargin)
		}

		// A call never waits behind a poll in flight: hold a poll's later page at the fake, and make a call while it
		// is held.
		hold := env.Script(gh).Hold(func(r *http.Request) bool {
			return anyIssueListPolls(fakes.Recorded{Method: r.Method, Path: r.URL.Path}) && r.URL.Query().Get("page") != ""
		})
		t.Cleanup(hold.Release)
		select {
		case <-hold.Held():
		case <-time.After(3 * time.Minute):
			t.Fatal("no poll asked for a later page of the issue list to hold")
		}
		func() {
			defer hold.Release()
			cctx, cancel := context.WithTimeout(ctx, heldPollWait)
			defer cancel()
			start := time.Now()
			r, err := app.Op(cctx, env.Conn(gh), "github.issue.get",
				map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo, "number": fakes.GitHubIssuePlain})
			if err != nil || r.Status != http.StatusOK {
				t.Errorf("a github call while a poll's page was held: %v after %v: the call waited behind the poll in "+
					"flight", err, time.Since(start).Round(time.Millisecond))
				return
			}
			t.Logf("a github call while a poll's page was held took %v", time.Since(start).Round(time.Millisecond))
		}()

		// The calls' reserve: with the storm's other sources gone, the app's source polls every min_s while its
		// backlog lasts. Right after one of its polls, calls drain the group's bucket and then keep it low, below
		// the reserve (half the burst) plus the next poll's request: an ordinary poll may not take the reserve, so
		// the source doesn't poll before the bucket has refilled past it. A poll that would miss its cap waiting is
		// urgent and may (ceiling.Groups' floor of polls); see ordinaryUntil below.
		deleteExtra()
		lastStart, end := time.Time{}, time.Now()
		for range 2 { // the second poll after the deletion: the shared budget's debt has been paid by then
			if lastStart, ok = polls.waitNext(end.Add(time.Millisecond), 3*time.Minute); !ok {
				t.Fatal("the app's source stopped polling after the storm's other sources were deleted")
			}
			end = polls.burstEnd(lastStart)
		}
		// Drain it with calls side by side: one call at a time drains it only while a call takes less than the
		// group's refill interval, which a loaded machine doesn't promise. A call served after the first refusal
		// counts as spent from the drained bucket.
		drained, spent, err := drainGroup(ctx, app, env.Conn(gh), end.Add(15*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		tick := time.NewTicker(starveEvery)
		for time.Since(lastStart) < reserveWindow {
			<-tick.C
			if ok, err := callOnce(ctx, app, env.Conn(gh)); ok {
				spent = append(spent, time.Now())
			} else if err == nil || !strings.Contains(err.Error(), "rate_limited") {
				t.Fatalf("a call while the group was drained: %v", err)
			}
		}
		tick.Stop()
		// Which polls must have been ordinary. The scheduler polls a source at most cap − its recent polls' longest
		// duration (the last five) − latency.Margin after its last (maxInterval); a poll waiting for the reserve turns
		// urgent once the wait it is told would take it past that, and an urgent poll may take the reserve. During the
		// backlog a poll pages through up to ten pages one request at a time, which on a loaded host takes long
		// enough to bring that point inside reserveWindow: a poll 25 s long leaves 30 s, the source's next due poll.
		// The durations are the fake's view of the polls plus what the broker's timing adds (pollOverhead), and the
		// wait an urgent poll is told is at most the reserve and its request at the group's rate.
		all := pollsOf(polls.between(time.Time{}, time.Time{}))
		var longest time.Duration
		recent := 0
		for i := len(all) - 1; i >= 0 && recent < 5; i-- {
			if all[i].start.After(lastStart) {
				continue
			}
			longest = max(longest, all[i].end.Sub(all[i].start)+pollOverhead)
			recent++
		}
		urgentLead := time.Duration(math.Ceil((reserveTokens + 1) / groupRPS * float64(time.Second)))
		ordinaryUntil := lastStart.Add(min(reserveWindow, sourceCap-longest-latency.Margin-urgentLead))
		t.Logf("calls' reserve: the source's recent polls took up to %v (with the broker's overhead), so its polls up "+
			"to %v after its last are ordinary", longest.Round(100*time.Millisecond),
			ordinaryUntil.Sub(lastStart).Round(100*time.Millisecond))
		// The check shows the reserve only if it covers the source's next due poll: a broker that let ordinary polls
		// take the reserve would poll then. Polls so slow that the source turns urgent before it is due leave nothing
		// to tell the two apart, and the check would pass whatever the broker did.
		if due := sourceMinS + sourceMinS*schedJitterPct/100; ordinaryUntil.Sub(lastStart) < due {
			t.Errorf("calls' reserve: the source's recent polls took up to %v, so it may poll urgently %v after its "+
				"last, before it is next due (%v): the check can't show that an ordinary poll leaves the reserve",
				longest.Round(100*time.Millisecond), ordinaryUntil.Sub(lastStart).Round(100*time.Millisecond), due)
		}
		// A poll the fake saw before the refusal came back may have started before the broker refused the call, when
		// the bucket held anything: only the polls after it are bounded.
		for _, pl := range all {
			p := pl.start
			if !p.After(drained.back) {
				continue
			}
			if p.After(ordinaryUntil) {
				t.Logf("calls' reserve: the source polled %v after its last poll, when it may have been urgent",
					p.Sub(lastStart).Round(time.Second))
				break
			}
			// What the bucket held when the poll started, at most: under one request at the refusal, the rate since
			// the refused call was sent (the refusal came no earlier), less the calls served.
			n := 0
			for _, c := range spent {
				if c.Before(p) {
					n++
				}
			}
			held := 1 + groupRPS*p.Sub(drained.sent).Seconds() - float64(n)
			if held < reserveTokens+1-reserveSlack {
				t.Errorf("the source polled %v after its last poll with at most %.1f requests in the group's bucket "+
					"(%v after the refused call was sent, %d calls served since), under the calls' reserve (%v) + one: "+
					"a poll took the calls' reserve", p.Sub(lastStart).Round(time.Second), held,
					p.Sub(drained.sent).Round(time.Millisecond), n, reserveTokens)
				break
			}
			t.Logf("calls' reserve: the source polled %v after its last poll with at most %.1f requests in the group's "+
				"bucket", p.Sub(lastStart).Round(time.Second), held)
		}
		t.Logf("calls' reserve: drained %v after the poll (the refusal took %v to come back), %d calls served in the "+
			"next %v", drained.sent.Sub(lastStart).Round(100*time.Millisecond),
			drained.back.Sub(drained.sent).Round(time.Millisecond), len(spent), reserveWindow-drained.sent.Sub(lastStart))

		// Retry-After: wait for the backlog to drain (no poll for 10 s), then answer the next poll 429 for 90 s: longer
		// than the broker's own first backoff after a 429 (at most 60 s, min_s × 2), so only the hint explains it.
		for drained := time.Now().Add(3 * time.Minute); ; {
			ts := polls.since(time.Now().Add(-10 * time.Second))
			if len(ts) == 0 {
				break
			}
			if time.Now().After(drained) {
				t.Fatal("the backlog never drained")
			}
			time.Sleep(time.Second)
		}
		const hint = 90 * time.Second
		env.Script(gh).Fail(fakes.ScriptFault{Status: http.StatusTooManyRequests, RetryAfter: hint})
		armed := time.Now()
		t0, ok := polls.waitNext(armed, 6*time.Minute)
		if !ok {
			t.Fatal("no poll took the 429")
		}
		t1, ok := polls.waitNext(t0.Add(time.Millisecond), hint+3*time.Minute)
		if !ok {
			t.Fatalf("the source never polled again after a 429 with Retry-After %v", hint)
		}
		t.Logf("Retry-After %v: the next poll came %v after the 429", hint, t1.Sub(t0).Round(100*time.Millisecond))
		if t1.Sub(t0) < hint-time.Second {
			t.Errorf("the source polled %v after a 429 with Retry-After %v", t1.Sub(t0), hint)
		}
	})

	t.Run("revoked app", func(t *testing.T) {
		t.Parallel()
		jr := ServiceNamed(t, "jira")
		con := env.Conn(jr)
		app := env.App(t, "Revoked app", AppOptions{})
		control := env.App(t, "Control app", AppOptions{})
		revokedPolls := env.watchRequests(fakes.HostAtlassianCloud, jqlProject(fakes.JiraProjectKel))
		t.Cleanup(revokedPolls.stop)
		controlPolls := env.watchRequests(fakes.HostAtlassianCloud, jqlProject(fakes.JiraProjectOps))
		t.Cleanup(controlPolls.stop)
		var w string
		for _, b := range []struct {
			app     *exampleapp.App
			project string
			watch   *string
		}{{app, fakes.JiraProjectKel, &w}, {control, fakes.JiraProjectOps, nil}} {
			sub, err := b.app.CreateSubscription(ctx, "app")
			if err != nil {
				t.Fatal(err)
			}
			wt, err := b.app.Watch(ctx, sub.Id, con, jr.Kind, map[string]any{"project": b.project}, jr.Events)
			if err != nil {
				t.Fatal(err)
			}
			if b.watch != nil {
				*b.watch = wt.Id
			}
		}
		for name, l := range map[string]*requestLog{"revoked": revokedPolls, "control": controlPolls} {
			if _, ok := l.waitNext(time.Time{}, time.Minute); !ok {
				t.Fatalf("the %s app's jira source never polled", name)
			}
		}
		if _, err := env.S.Owner.Must(http.StatusNoContent, stack.Request{Method: "DELETE", Route: "/v1/me/apps/{app}",
			Params: map[string]string{"app": app.ClientID()}}); err != nil {
			t.Fatalf("revoke the app: %v", err)
		}
		revoked := time.Now()
		// Changes in both projects every 20 s keep a live source near its fastest cadence (30 s); a poll already in
		// flight at the revocation may finish.
		for i := range 4 {
			for _, p := range []string{"KEL", "OPS"} {
				env.Apply(jr, fakes.Change{Kind: fakes.ChangeCreate, Target: p, ID: fmt.Sprintf("%s-%d", p, 950+i),
					Data: map[string]any{"summary": fmt.Sprintf("app-revoked-%d-%d", i, time.Now().UnixNano())}})
			}
			time.Sleep(20 * time.Second)
		}
		window := revoked.Add(5 * time.Second)
		if n := len(controlPolls.since(window)); n == 0 {
			t.Fatalf("the control app's jira source didn't poll in the %v after the revocation either: nothing shown",
				time.Since(window).Round(time.Second))
		}
		if ts := revokedPolls.since(window); len(ts) > 0 {
			t.Errorf("the revoked app's jira source polled %d times after the revocation, first %v after it",
				len(ts), ts[0].Sub(revoked).Round(time.Second))
		}
		// The admin's view of the watch: it is no longer active.
		res, err := env.S.Owner.Must(http.StatusOK, stack.Request{Method: "GET", Route: "/v1/watches",
			Query: url.Values{"limit": {"200"}}})
		if err != nil {
			t.Fatal(err)
		}
		var page struct {
			Items []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			} `json:"items"`
		}
		if err := res.Decode(&page); err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(page.Items, func(x struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		}) bool {
			return x.ID == w
		})
		switch {
		case i < 0:
			t.Logf("the revoked app's watch %s is gone from the admin's list", w)
		case page.Items[i].Status == "active":
			t.Errorf("the revoked app's watch %s is still active", w)
		default:
			t.Logf("the revoked app's watch %s is %s", w, page.Items[i].Status)
		}
	})
}
