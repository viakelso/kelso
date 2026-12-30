package keeper

import (
	"context"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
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
	// Tell sends a notice about what is left for good: for a run whose answer reaches nobody who can act on it.
	Tell bool
}

// RequestLimits are for a request that a person waits for.
var RequestLimits = Limits{Time: 10 * time.Second, Items: 50}

const (
	// endWithin is how long failures to end an item are retried, counted from when its broker was last away. Until then
	// the broker isn't told to disable the connection, so it is short.
	endWithin = 10 * time.Minute
	// sweepEndTime and sweepEndItems bound the endings of one pass: the gateway's other work waits for it.
	sweepEndTime  = 30 * time.Second
	sweepEndItems = 200
	// maxRateWait is the longest rate limit a run waits for rather than leaving the rest to the next one.
	maxRateWait = 2 * time.Second
)

// Reach is how the broker holding a connection stands.
type Reach int

const (
	Here Reach = iota
	Away       // not connected; it may come back
	Gone       // revoked: it never comes back
)

// lastCall is how long before an item acts its ending is given up while the broker is away: the people who can end it at
// the service must hear of it while there is time.
const lastCall = 48 * time.Hour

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
// calls Config.Finished when it is through. End works on after ctx is cancelled, within lim. With an error nothing is
// known about the items; they stay recorded and Sweep ends them.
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
	type halt struct {
		code  string
		final bool
		away  bool
	}
	halted := map[string]halt{} // connections with a failure that every further item would meet too
	reached := map[string]bool{}
	ended := map[core.ConnectionID]int{}
	var roots []core.PrincipalID // the chain's root of each of out.Left
	tried := 0
	for _, it := range rows {
		con := core.ConnectionID(it.ConnectionID)
		left := leftOf(it)
		giveUp := func(code string) {
			left.Code, left.Retrying = code, false
			if err := k.cfg.Items.Drop(ctx, wsp, it); err != nil {
				k.cfg.Log.Error("keeper: dropping an item that couldn't be ended", "item", it.Item, "err", err.Error())
			}
		}
		if !reached[it.ConnectionID] && halted[it.ConnectionID].code == "" {
			reach := Here
			if k.cfg.Reachable != nil {
				reach = k.cfg.Reachable(ctx, wsp, con)
			}
			switch reach {
			case Here:
				reached[it.ConnectionID] = true
			case Gone:
				halted[it.ConnectionID] = halt{code: codeRevoked, final: true}
			default:
				halted[it.ConnectionID] = halt{code: string(problem.BrokerUnavailable), away: true}
				if err := k.cfg.Items.EndWaits(ctx, wsp, con, now); err != nil {
					k.cfg.Log.Error("keeper: an ending that waits for its broker", "connection", it.ConnectionID, "err", err.Error())
				}
			}
		}
		h := halted[it.ConnectionID]
		switch {
		case it.ActsAt != nil && !it.ActsAt.After(now):
			giveUp(codeActed)
		case h.code != "" && (h.final || h.away && it.ActsAt != nil && it.ActsAt.Sub(now) <= lastCall):
			giveUp(h.code)
		case h.code != "":
			left.Code = h.code
		case it.NextTry.After(now):
			left.Code = codeInHand
			if it.LastError != nil {
				left.Code = leftCode(*it.LastError)
			}
		case tried >= lim.Items || run.Err() != nil:
			left.Code = codeNotTried
		default:
			ok, err := k.cfg.Items.Claim(ctx, wsp, it, now.Add(lease))
			if err != nil || !ok {
				left.Code = codeInHand
				break
			}
			tried++
			res, err := k.endOne(run, pipeline.Renewal{Principal: keeperPrincipal(wsp, it), Connection: con, Op: it.Op,
				Item: it.Item, Input: it.Input, Chain: it.Chain, Family: it.FamilyID})
			switch {
			case err == nil && res.Released != "":
				left.Code, left.Retrying = core.KeptRescheduled, false // the pipeline dropped it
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
				overdue := it.EndingSince != nil && now.Sub(*it.EndingSince) >= endWithin
				if every {
					halted[it.ConnectionID] = halt{code: code, final: !again || overdue}
				}
				if !again || overdue {
					giveUp(code)
					break
				}
				left.Code = code
				if err := k.cfg.Items.Failed(ctx, wsp, it, code, now.Add(retryMin), nil); err != nil {
					k.cfg.Log.Error("keeper: recording a failed ending", "item", it.Item, "err", err.Error())
				}
			}
		}
		k.cfg.Log.Warn("keeper: a kept item is left at the service, which acts on it by itself", "connection", it.ConnectionID,
			"op", it.Op, "item", it.Item, "channel", left.Channel, "acts_at", left.ActsAt, "code", left.Code, "retrying", left.Retrying)
		out.Left = append(out.Left, left)
		roots = append(roots, core.PrincipalID(it.Chain[0]))
	}
	for _, con := range cons {
		k.recordEnded(ctx, wsp, con, ended[con], out.Left)
	}
	if lim.Tell {
		k.tellLeft(ctx, wsp, out.Left, roots)
	}
	return out, nil
}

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

// recordEnded audits what a run did to a connection's items for good; what is still tried has its own entry later.
func (k *Keeper) recordEnded(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, ended int, all []core.KeptLeft) {
	var left []map[string]any
	n := 0
	for _, l := range all {
		if l.Connection != con || l.Retrying {
			continue
		}
		if n++; n > maxListed {
			continue
		}
		f := map[string]any{"item": l.Item, "code": l.Code}
		if l.Channel != "" {
			f["channel"] = l.Channel
		}
		if !l.ActsAt.IsZero() {
			f["acts_at"] = l.ActsAt.Format(time.RFC3339)
		}
		left = append(left, f)
	}
	if k.cfg.Audit == nil || ended == 0 && n == 0 {
		return
	}
	fields := map[string]any{"connection": string(con), "actor": "gateway", "deleted": ended, "left": n}
	if n > 0 {
		fields["items"] = left
	}
	if err := k.cfg.Audit(ctx, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventEnded, Time: k.cfg.Clock.Now(),
		Fields: fields}); err != nil {
		k.cfg.Log.Error("keeper: the audit entry of an ending", "connection", string(con), "err", err.Error())
	}
}

// tellLeft tells the people who can end them at the service about the items that are left for good, in one notice for
// each of them and connection.
func (k *Keeper) tellLeft(ctx context.Context, wsp core.WorkspaceID, left []core.KeptLeft, roots []core.PrincipalID) {
	if k.cfg.Notifier == nil {
		return
	}
	type to struct {
		user core.UserID
		con  core.ConnectionID
	}
	who := map[[2]string][]core.UserID{}
	notices := map[to][]core.KeptLeft{}
	var order []to
	for i, l := range left {
		if l.Retrying {
			continue
		}
		root := roots[i]
		key := [2]string{string(l.Connection), string(root)}
		users, ok := who[key]
		if !ok {
			var err error
			if users, err = k.cfg.Items.Recipients(ctx, wsp, l.Connection, root); err != nil {
				k.cfg.Log.Warn("keeper: finding who to tell", "connection", string(l.Connection), "err", err.Error())
			}
			who[key] = users
		}
		for _, u := range users {
			t := to{u, l.Connection}
			if notices[t] == nil {
				order = append(order, t)
			}
			notices[t] = append(notices[t], l)
		}
	}
	for _, t := range order {
		k.send(ctx, wsp, t.user, core.KeepNotice{Connection: t.con, Left: notices[t]})
	}
}

// sweepEndings goes on ending the items of connections that ended, and tells Config.Finished of each that is through.
func (k *Keeper) sweepEndings(ctx context.Context, wsp core.WorkspaceID) error {
	cons, err := k.cfg.Items.Ending(ctx, wsp)
	if err != nil {
		return err
	}
	until := time.Now().Add(sweepEndTime)
	for _, con := range cons {
		wait := time.Until(until)
		if ctx.Err() != nil || wait <= 0 {
			return ctx.Err()
		}
		res, err := k.End(ctx, wsp, []core.ConnectionID{con}, Limits{Time: wait, Items: sweepEndItems, Tell: true})
		if err != nil {
			k.cfg.Log.Error("keeper: ending items", "connection", string(con), "err", err.Error())
			continue
		}
		if !res.Retrying(con) && k.cfg.Finished != nil {
			k.cfg.Finished(ctx, wsp, con)
		}
	}
	return nil
}
