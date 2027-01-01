package keeper

import (
	"context"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// Ending. An item kelso stops renewing isn't gone: the service does by itself what it stands for when its time comes (a
// Slack draft posts). So before a connection's credential goes (the connection is removed, its owner leaves), its items
// are ended at the service (End; manifest keep.end), while the gateway has stopped the connection and its broker has
// not. What can't be ended is named: in the answer, in the log and in an audit entry (EventEnded), and to a person who
// can end it at the service (Notifier).

// Limits bound one run of End: a request can't wait for many items or a slow service. What it doesn't reach, the next
// passes of Sweep end.
type Limits struct {
	Time  time.Duration
	Items int // asked of the service at most
	// Last gives up what this run couldn't end, also because its broker isn't here: nobody tries it later.
	Last bool
	// GiveUp, if set, gives up everything with this code and asks no service: the credential goes at once.
	GiveUp string
}

// RequestLimits are for a request that a person waits for (FollowUpTime).
var RequestLimits = Limits{Time: 5 * time.Second, Items: 50}

const (
	// endWithin is how long failures to end an item are retried, counted from when its broker was last away, and endTries
	// how often at least: time in which nobody tried (the gateway was down, other connections took the pass) isn't a try.
	// Until then the broker isn't told to disable the connection, so both are small.
	endWithin = 10 * time.Minute
	endTries  = 3
	// sweepEndTime and sweepEndItems bound the endings of one pass: the gateway's other work waits for it.
	sweepEndTime  = 30 * time.Second
	sweepEndItems = 200
	// maxRateWait is the longest rate limit a run waits for rather than leaving the rest to the next one.
	maxRateWait = 2 * time.Second
	// tellTries is how often the people who are to hear of a given-up item are tried, ever later up to retryMax apart: about
	// a day. The audit log and the gateway's log have it from the start.
	tellTries = 24
	// OwedAfter is how old a stop is before a sweep tells its broker: the request that made it does so itself.
	OwedAfter = time.Minute
	// owedTime bounds the telling of one broker.
	owedTime = 10 * time.Second
	// owedPage is how many of them are read at a time.
	owedPage = 500
	// presence is how long after a broker was last heard of (its Health frames come every 30 s) it counts as connected to
	// another gateway.
	presence = 2 * time.Minute
)

// Reach is how the broker holding a connection stands.
type Reach int

const (
	Here      Reach = iota
	Elsewhere       // connected to another gateway, which ends its items
	Away            // connected to none; it may come back
	Gone            // revoked: it never comes back
)

// ReachOf is how a broker stands that isn't connected to this gateway. The database says it, so that all gateways judge
// alike: one without the broker's tunnel must neither put an ending off nor give it up for the one that has it.
func ReachOf(b store.Broker, now time.Time) Reach {
	switch {
	case b.Status == "revoked":
		return Gone
	case b.LastSeen != nil && now.Sub(*b.LastSeen) < presence && (b.DisconnectedAt == nil || b.DisconnectedAt.Before(*b.LastSeen)):
		return Elsewhere
	}
	return Away
}

// lastCall is how long before an item acts its ending is given up while the broker is away: the people who can end it at
// the service must hear of it while there is time.
const lastCall = 48 * time.Hour

// noTime is how long after its renew time an item is given up while the broker is away when its record doesn't say when it
// acts: some time after the renew time, so nobody can be told in time for certain, but somebody must hear of it.
const noTime = 7 * 24 * time.Hour

// soon reports whether people must hear of it now that it can't be ended while its broker is away.
func soon(it store.KeptItem, now time.Time) bool {
	if it.ActsAt == nil {
		return now.Sub(it.RenewAt) >= noTime
	}
	return it.ActsAt.Sub(now) <= lastCall
}

// EventEnded is the audit event of a run of End that ended items or left some for good.
const EventEnded = "connection.drafts_ended"

// maxListed bounds the items one audit entry names; a log line names each.
const maxListed = 100

// The codes of an item that is still tried, beside a problem code.
const (
	codeInHand   = "in_progress" // a renewal or another gateway has it
	codeNotTried = "not_reached" // the run's limits
	codeTimeout  = "timeout"
	codeActed    = core.KeptActed // its time came before it could be ended
	codeAuth     = "credential_refused"
	codeRevoked  = "broker_revoked"
)

// End ends the kept items of these connections at their services and says what is left. The caller has stopped the
// connections at the gateway, so no call makes new items, and tells a connection's broker to disable it only when
// nothing of it is Retrying: the broker holds the credential that ends them. What is Retrying, Sweep goes on with, and
// sees that the broker is told (Config.TellBroker). End works on after ctx is cancelled, within lim. With an error nothing
// is known about the items; they stay recorded and Sweep ends them.
//
// An item that is given up stays recorded until its audit entry is written and somebody has been told: the row goes from
// "to end" to "to be told of" in the entry's transaction, and Sweep tells them and drops it then (tellGiven). End itself tells
// nobody: that somebody waits for its answer doesn't show that they will get it.
func (k *Keeper) End(ctx context.Context, wsp core.WorkspaceID, cons []core.ConnectionID, lim Limits) (core.KeptEnded, error) {
	var out core.KeptEnded
	if len(cons) == 0 {
		return out, nil
	}
	// Bookkeeping goes on a little past the limit, so that what was done is recorded.
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), lim.Time+10*time.Second)
	defer stop()
	run, cancel := context.WithTimeout(ctx, lim.Time)
	defer cancel()
	now := k.cfg.Clock.Now()
	if err := k.cfg.Items.End(ctx, wsp, cons, now, now.Add(lease)); err != nil {
		return out, err
	}
	rows, err := k.cfg.Items.Of(ctx, wsp, cons)
	if err != nil {
		return out, err
	}
	// Without MayEnd nothing is asked of a service: the items wait, and what can't be ended anyway is still given up, so that
	// the broker needn't wait for it.
	began, resting, err := k.cfg.MayEnd(ctx, wsp)
	if err != nil {
		k.cfg.Log.Warn("keeper: whether drafts may be ended", "err", err.Error())
		resting = core.CheckUnavailable(err)
	}
	waits := func(con core.ConnectionID) {
		if err := k.cfg.Items.EndWaits(ctx, wsp, con, now); err != nil {
			k.cfg.Log.Error("keeper: an ending that waits", "connection", string(con), "err", err.Error())
		}
	}
	type halt struct {
		code  string
		final bool
		away  bool
	}
	halted := map[string]halt{} // connections with a failure that every further item would meet too
	reached := map[string]bool{}
	ended := map[core.ConnectionID]int{}
	given := map[core.ConnectionID][]Given{}
	at := map[string]int{} // where out.Left has a given-up item, by its row
	tried := 0
	until := now.Add(lease)
	for _, it := range rows {
		con := core.ConnectionID(it.ConnectionID)
		left := leftOf(it)
		if it.LeftCode != nil {
			continue
		}
		unreached := false // the run's limits kept it from being tried, so the next run does that
		giveUp := func(code string) { left.Code, left.Retrying = code, false }
		if lim.GiveUp == "" && !reached[it.ConnectionID] && halted[it.ConnectionID].code == "" {
			reach := Here
			if k.cfg.Reachable != nil {
				reach = k.cfg.Reachable(ctx, wsp, con)
			}
			switch {
			case reach == Here && resting != nil:
				halted[it.ConnectionID] = halt{code: string(resting.Code)}
				waits(con)
			case reach == Here:
				reached[it.ConnectionID] = true
			case reach == Elsewhere:
				halted[it.ConnectionID] = halt{code: codeNotTried}
			case reach == Gone:
				halted[it.ConnectionID] = halt{code: codeRevoked, final: true}
			default:
				halted[it.ConnectionID] = halt{code: string(problem.BrokerUnavailable), away: true}
				waits(con)
			}
		}
		h := halted[it.ConnectionID]
		switch {
		case it.ActsAt != nil && !it.ActsAt.After(now):
			giveUp(codeActed)
		case lim.GiveUp != "":
			giveUp(lim.GiveUp)
		case h.code != "" && (h.final || h.away && soon(it, now)):
			giveUp(h.code)
		case h.code != "":
			left.Code = h.code
		case it.NextTry.After(now):
			left.Code = codeInHand
			if it.LastError != nil {
				left.Code = leftCode(*it.LastError)
			}
		case tried >= lim.Items || run.Err() != nil:
			left.Code, unreached = codeNotTried, true
		default:
			ok, err := k.cfg.Items.Claim(ctx, wsp, it, until)
			if err != nil || !ok {
				left.Code = codeInHand
				break
			}
			it.NextTry = until
			tried++
			by := keeperPrincipal(wsp, it)
			by.ManagedEpoch, by.ManagedNarrowings = began.Stops, began.Narrowings
			res, err := k.endOne(run, pipeline.Renewal{Principal: by, Connection: con, Op: it.Op,
				Item: it.Item, Input: it.Input, Chain: it.Chain, Family: it.FamilyID, Consumer: it.Consumer})
			switch {
			case err == nil && res.Released != "":
				left.ActsAt = time.Time{} // sooner than recorded, and the record doesn't say when
				giveUp(core.KeptRescheduled)
			case err == nil:
				ended[con]++
				out.Ended++
				continue
			case res.Executed && pipeline.Gone(err) && pipeline.IsTentative(it.Item):
				k.absent(ctx, wsp, it)
				if it.LastError != nil && *it.LastError == absentCode {
					continue // absent twice: never made, and dropped
				}
				left.Code = core.KeptUnsure
			case res.Executed && pipeline.Gone(err):
				continue // sent or deleted at the service already; the pipeline dropped it
			default:
				code, again, every := endFailure(err, run.Err() != nil)
				resting := liveRefusal(err)
				overdue := !resting && it.EndingSince != nil && now.Sub(*it.EndingSince) >= endWithin && it.Attempts+1 >= endTries
				if every {
					halted[it.ConnectionID] = halt{code: code, final: !again || overdue}
				}
				if !again || overdue || lim.Last {
					giveUp(code)
					break
				}
				left.Code = code
				if resting { // the service wasn't asked, so none of the time to end them has passed
					err = k.cfg.Items.EndRefused(ctx, wsp, it, code, now, now.Add(retryMin))
				} else {
					err = k.cfg.Items.Failed(ctx, wsp, it, code, now.Add(retryMin), nil)
				}
				if err != nil {
					k.cfg.Log.Error("keeper: recording a failed ending", "item", it.Item, "err", err.Error())
				}
			}
		}
		if lim.Last && left.Code != codeInHand && !unreached {
			left.Retrying = false
		}
		if !left.Retrying {
			it.Attempts = 0 // from here on they count the telling
			given[con] = append(given[con], Given{it, left})
			at[rowKey(it)] = len(out.Left)
		}
		out.Left = append(out.Left, left)
	}
	for _, con := range cons {
		won, err := k.leave(ctx, wsp, con, ended[con], given[con], now)
		if err != nil {
			k.cfg.Log.Error("keeper: recording what an ending did; what it gave up is tried again", "connection", string(con), "err", err.Error())
		}
		for _, g := range won {
			delete(at, rowKey(g.Item))
		}
	}
	for _, i := range at { // not recorded, or another gateway has it: whoever gives it up names it
		out.Left[i].Retrying = true
	}
	for _, l := range out.Left {
		k.cfg.Log.Warn("keeper: a kept item is left at the service, which acts on it by itself", "connection", string(l.Connection),
			"op", l.Op, "item", l.Item, "channel", l.Channel, "acts_at", l.ActsAt, "code", l.Code, "retrying", l.Retrying)
	}
	return out, nil
}

// EndAll ends what is kept with the workspace's stopped connections, and returns how much is still to be ended. last: nobody
// tries it later, so what can't be ended now is given up and named (Limits.Last).
func (k *Keeper) EndAll(ctx context.Context, wsp core.WorkspaceID, last bool) (open int, err error) {
	cons, err := k.cfg.Items.Ending(ctx, wsp)
	if err != nil {
		return 0, err
	}
	res, err := k.End(ctx, wsp, cons, Limits{Time: sweepEndTime, Items: sweepEndItems, Last: last})
	if err != nil {
		return 0, err
	}
	for _, l := range res.Left {
		if l.Retrying {
			open++
		}
	}
	return open, nil
}

// GivenUp are the items that were given up and that nobody was told of yet. While the workspace is closed that is every one that
// its deletion gave up: tellGiven waits.
func GivenUp(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) ([]core.KeptLeft, error) {
	rows, err := q.KeptGivenUp(ctx, string(wsp))
	if err != nil {
		return nil, err
	}
	out := make([]core.KeptLeft, len(rows))
	for i, it := range rows {
		out[i] = leftOf(it)
		out[i].Code, out[i].Retrying = *it.LeftCode, false
	}
	return out, nil
}

func rowKey(it store.KeptItem) string { return it.ConnectionID + "\x00" + it.Op + "\x00" + it.Item }

// endOne ends one item. A rate limit that is over soon (the broker's own, a few requests a second) is waited for: most
// runs with more than a few items would meet it.
func (k *Keeper) endOne(ctx context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error) {
	for {
		res, err := k.cfg.Renewer.End(ctx, rn)
		var ke *kelso.Error
		if err == nil || !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter > maxRateWait {
			return res, err
		}
		select {
		case <-ctx.Done():
			return res, err
		case <-time.After(max(ke.RetryAfter, 100*time.Millisecond)):
		}
	}
}

// leftOf is what people are told of an item, as one still tried.
func leftOf(it store.KeptItem) core.KeptLeft {
	l := core.KeptLeft{Connection: core.ConnectionID(it.ConnectionID), Op: it.Op, Item: it.Item, Retrying: true,
		Channel: inputField(it.Input, "channel")}
	if pipeline.IsTentative(it.Item) {
		l.Item = "" // kelso's own key means nothing at the service
	}
	if it.ActsAt != nil {
		l.ActsAt = it.ActsAt.UTC()
	}
	return l
}

func leftCode(lastError string) string {
	if lastError == absentCode {
		return core.KeptUnsure
	}
	return lastError
}

// liveRefusal reports that the live check refused the ending, or couldn't be made: it waits until the workspace may be used
// again, or for the next round where only the ceiling was lowered meanwhile, and that says nothing about the service.
func liveRefusal(err error) bool {
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		return false
	}
	switch ke.Code {
	case problem.AppStopped, problem.WorkspaceSuspended, problem.WorkspaceDeleting, problem.CheckUnavailable:
		return true
	case problem.Conflict:
		return ke.Detail == core.StoppedSince || ke.Detail == core.NarrowedSince
	}
	return false
}

// endFailure judges a failed ending: its code for people, whether trying again can help (the broker is away, the
// service is busy or down), and whether every other item of the connection would fail the same way now.
func endFailure(err error, timedOut bool) (code string, again, every bool) {
	if timedOut || errors.Is(err, context.DeadlineExceeded) {
		return codeTimeout, true, true
	}
	c := kelso.CodeOf(err)
	var ke *kelso.Error
	if errors.As(err, &ke) {
		if ke.Detail == string(kit.ErrAuthInvalid) {
			return codeAuth, false, true
		}
		if ke.Refusal != "" && c == problem.BrokerRefused {
			// Of the connection (disabled at the broker too, no credential, writes not allowed), or of the one request.
			return ke.Refusal, false, slices.Contains([]string{grant.RefusalConnectionUnknown, grant.RefusalCredentialMissing,
				grant.RefusalCredentialMoved, grant.RefusalCeilingDenied}, ke.Refusal)
		}
	}
	if liveRefusal(err) {
		return string(c), true, true
	}
	switch c {
	case problem.BrokerUnavailable, problem.BrokerStoreUnavailable, problem.RateLimited, problem.LimitExceeded:
		return string(c), true, true
	case problem.Transient, problem.UpstreamError, problem.UnknownOutcome, problem.Internal:
		return string(c), true, false
	case problem.BrokerUpgradeNeeded:
		return string(c), false, true
	}
	return string(c), false, false
}

// leave gives up items of a connection and audits, in the same transaction, what the run did to its items for good; what is
// still tried has its own entry later. It returns those given up: another gateway may have been faster.
func (k *Keeper) leave(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, ended int, given []Given, tell time.Time) (won []Given, err error) {
	if ended == 0 && len(given) == 0 {
		return nil, nil
	}
	write := func(ctx context.Context) error {
		return k.cfg.Items.Leave(ctx, wsp, given, tell, func(ctx context.Context, q *store.Queries, w []Given) error {
			won = w
			if k.cfg.Audit == nil || ended == 0 && len(won) == 0 {
				return nil
			}
			return k.cfg.Audit(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventEnded, Time: k.cfg.Clock.Now(),
				Fields: endedFields(con, ended, won)})
		})
	}
	if ended > 0 {
		err = audit.Ran(ctx, wsp, core.AuditAdmin, write)
	} else {
		err = write(ctx) // nothing happened yet: without the entry the items are tried again, so none is lost
	}
	if err != nil {
		return nil, err
	}
	return won, nil
}

func endedFields(con core.ConnectionID, ended int, given []Given) map[string]any {
	var left []map[string]any
	for _, g := range given[:min(len(given), maxListed)] {
		f := map[string]any{"item": g.Left.Item, "code": g.Left.Code}
		if g.Left.Channel != "" {
			f["channel"] = g.Left.Channel
		}
		if !g.Left.ActsAt.IsZero() {
			f["acts_at"] = g.Left.ActsAt.Format(time.RFC3339)
		}
		left = append(left, f)
	}
	fields := map[string]any{"connection": string(con), "actor": "gateway", "deleted": ended, "left": len(given)}
	if len(given) > 0 {
		fields["items"] = left
	}
	return fields
}

// tellGiven tells the people who can end them at the service about the given-up items of a connection, in one notice for
// each of them, and drops those they all have heard of; the others are tried again later. While the workspace may not be used
// they wait.
func (k *Keeper) tellGiven(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) error {
	if _, may, err := k.cfg.InUse.Now(ctx, wsp); !may {
		return err
	}
	rows, err := k.cfg.Items.Of(ctx, wsp, []core.ConnectionID{con})
	if err != nil {
		return err
	}
	now := k.cfg.Clock.Now()
	var given []Given
	for _, it := range rows {
		if it.LeftCode == nil || it.NextTry.After(now) {
			continue
		}
		left := leftOf(it)
		left.Code, left.Retrying = *it.LeftCode, false
		if ok, err := k.cfg.Items.Claim(ctx, wsp, it, now.Add(lease)); err != nil {
			return err
		} else if ok {
			given = append(given, Given{it, left})
		}
	}
	if k.cfg.Notifier == nil {
		for _, g := range given {
			k.done(ctx, wsp, g.Item)
		}
		return nil
	}
	type to struct {
		user core.UserID
		con  core.ConnectionID
	}
	who := map[[2]string][]core.UserID{}
	notices := map[to][]core.KeptLeft{}
	var order []to
	users := make([][]core.UserID, len(given))
	failed := make([]bool, len(given))
	for i, g := range given {
		key := [2]string{g.Item.ConnectionID, g.Item.Chain[0]}
		us, ok := who[key]
		if !ok {
			var err error
			if us, err = k.cfg.Items.Recipients(ctx, wsp, g.Left.Connection, core.PrincipalID(key[1])); err != nil {
				k.cfg.Log.Warn("keeper: finding who to tell", "connection", key[0], "err", err.Error())
				failed[i] = true
				continue
			}
			who[key] = us
		}
		users[i] = us
		for _, u := range us {
			if slices.Contains(g.Item.Told, string(u)) {
				continue
			}
			t := to{u, g.Left.Connection}
			if notices[t] == nil {
				order = append(order, t)
			}
			notices[t] = append(notices[t], g.Left)
		}
	}
	missed := map[to]bool{}
	for _, t := range order {
		missed[t] = !k.send(ctx, wsp, t.user, core.KeepNotice{Connection: t.con, Left: notices[t]})
	}
	for i, g := range given {
		told := slices.Clone(g.Item.Told)
		again := failed[i]
		for _, u := range users[i] {
			switch {
			case missed[to{u, g.Left.Connection}]:
				again = true
			case !slices.Contains(told, string(u)):
				told = append(told, string(u))
			}
		}
		if !again || g.Item.Attempts+1 >= tellTries {
			if again {
				k.cfg.Log.Error("keeper: nobody could be told of a kept item that is left at the service", "connection", g.Item.ConnectionID, "item", g.Item.Item)
			}
			k.done(ctx, wsp, g.Item)
			continue
		}
		if err := k.cfg.Items.Told(ctx, wsp, g.Item, told, k.cfg.Clock.Now().Add(backoff(int(g.Item.Attempts)))); err != nil {
			k.cfg.Log.Error("keeper: recording who was told", "item", g.Item.Item, "err", err.Error())
		}
	}
	return nil
}

// done drops a given-up item that was told of. If that fails, it is told of once more.
func (k *Keeper) done(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) {
	if err := k.cfg.Items.Done(ctx, wsp, it); err != nil {
		k.cfg.Log.Error("keeper: dropping an item that couldn't be ended", "item", it.Item, "err", err.Error())
	}
}

// sweepEndings goes on ending the items of connections that ended, and tells the people and the brokers what they are still
// owed. A pass that runs out of time is gone on with after the last connection it served, so that slow ones don't keep the
// others from ever having their turn.
func (k *Keeper) sweepEndings(ctx context.Context, wsp core.WorkspaceID) error {
	cons, err := k.cfg.Items.Ending(ctx, wsp)
	if err != nil {
		return err
	}
	slices.Sort(cons)
	at, found := slices.BinarySearch(cons, k.place(wsp).ending)
	if found {
		at++
	}
	var last core.ConnectionID
	until := time.Now().Add(sweepEndTime)
	for _, con := range slices.Concat(cons[at:], cons[:at]) {
		wait := time.Until(until)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if wait <= 0 {
			break
		}
		if _, err := k.End(ctx, wsp, []core.ConnectionID{con}, Limits{Time: wait, Items: sweepEndItems}); err != nil {
			k.cfg.Log.Error("keeper: ending items", "connection", string(con), "err", err.Error())
		}
		if err := k.tellGiven(ctx, wsp, con); err != nil {
			k.cfg.Log.Error("keeper: telling of given-up items", "connection", string(con), "err", err.Error())
		}
		last = con
	}
	k.move(wsp, func(p *place) { p.ending = last })
	return k.tellBrokers(ctx, wsp)
}

// place is where the last pass over a workspace stopped: the connection it served last. It is kept in memory: a gateway
// that starts begins anew.
type place struct{ ending, owed core.ConnectionID }

func (k *Keeper) place(wsp core.WorkspaceID) place {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.places[wsp]
}

func (k *Keeper) move(wsp core.WorkspaceID, to func(p *place)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.places[wsp]
	if to(&p); p == (place{}) {
		delete(k.places, wsp)
		return
	}
	k.places[wsp] = p
}

type (
	owedTo struct {
		wsp core.WorkspaceID
		con core.ConnectionID
	}
	owedNext struct {
		at    time.Time
		tries int
	}
)

// tellBrokers tells the brokers that are connected here of the stops they haven't confirmed. What is owed is read from the
// connections, not kept with the items: whichever run or gateway ended the last item, and whatever failed since, a later
// sweep finds it. A broker that refuses is asked ever later up to retryMax apart, and one that didn't answer isn't asked
// again in the same pass. Neither keeps the others waiting: a pass goes through all that is owed, and one that runs out of
// time is gone on with where it stopped.
func (k *Keeper) tellBrokers(ctx context.Context, wsp core.WorkspaceID) error {
	if k.cfg.TellBroker == nil || k.cfg.Connected == nil {
		return nil
	}
	here := k.cfg.Connected(wsp)
	if len(here) == 0 {
		return nil
	}
	now, until := k.cfg.Clock.Now(), time.Now().Add(sweepEndTime)
	last := k.place(wsp).owed
	seen, silent := map[core.ConnectionID]bool{}, map[core.BrokerID]bool{}
	pass := func(o Owing) (more bool) {
		t := owedTo{wsp, o.Connection}
		k.mu.Lock()
		next := k.owed[t]
		k.mu.Unlock()
		if silent[o.Broker] || now.Before(next.at) {
			return true
		}
		if time.Now().After(until) {
			return false
		}
		tctx, cancel := context.WithTimeout(ctx, owedTime)
		defer cancel()
		ok := k.cfg.TellBroker(tctx, wsp, o.Connection)
		silent[o.Broker] = !ok && tctx.Err() != nil
		last = o.Connection
		k.mu.Lock()
		defer k.mu.Unlock()
		if ok {
			delete(k.owed, t)
		} else {
			k.owed[t] = owedNext{at: now.Add(backoff(next.tries)), tries: next.tries + 1}
		}
		return true
	}
	// From where the last pass stopped to the end, then from the start until it meets what it has seen.
	for after, start := last, last == ""; ; {
		page, err := k.cfg.Items.Owed(ctx, wsp, now.Add(-OwedAfter), here, after, owedPage)
		if err != nil {
			return err
		}
		round := false
		for _, o := range page {
			if round = seen[o.Connection]; round {
				break
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !pass(o) {
				k.move(wsp, func(p *place) { p.owed = last })
				return nil
			}
			seen[o.Connection], after = true, o.Connection
		}
		switch {
		case round || len(page) < owedPage && start:
			k.mu.Lock()
			for t := range k.owed {
				if t.wsp == wsp && !seen[t.con] {
					delete(k.owed, t)
				}
			}
			k.mu.Unlock()
			k.move(wsp, func(p *place) { p.owed = "" })
			return nil
		case len(page) < owedPage:
			after, start = "", true
		}
	}
}
