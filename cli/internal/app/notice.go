package app

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// noticeWait bounds the notice: the person already has the result of their command.
const noticeWait = 3 * time.Second

// noticeNames is how many accesses a notice names. Agents set up on one day end on one day, and the result of the command
// must stay in sight.
const noticeNames = 3

// noticeEndingAccesses tells a person at a terminal which of their accesses end soon, at most once a day for each, and once for
// each which of them ended (05 The clock). An agent, which has no terminal, learns once a day when its own access ends, to pass it
// on. A person's script says nothing. A failure is silent: the command itself worked.
func (inv *invocation) noticeEndingAccesses(ctx context.Context) {
	s := inv.sess
	if s == nil {
		return
	}
	if t, err := s.tokens.Load(ctx); err != nil || t == nil {
		return // the command signed out
	}
	look := s.store.NoticeDue
	if !inv.env.StdoutTTY {
		look = s.store.OwnEndDue
	}
	if due, err := look(inv.env.Now()); err != nil || !due {
		return
	}
	ctx, stop := context.WithTimeout(ctx, noticeWait)
	defer stop()
	r, err := s.api().GetMeWithResponse(ctx)
	if err != nil || r.JSON200 == nil {
		return
	}
	if r.JSON200.Kind == api.MeKindAgent {
		inv.noticeOwnEnd(r.JSON200)
	}
	if !inv.env.StdoutTTY {
		return
	}
	var soon []api.EndingAccess
	if r.JSON200.EndingSoon != nil {
		soon = *r.JSON200.EndingSoon
	}
	holders := make([]string, len(soon))
	for i, a := range soon {
		holders[i] = a.Holder
	}
	var ended []api.EndedAccess
	if r.JSON200.Ended != nil {
		ended = *r.JSON200.Ended
	}
	ends := make([]string, len(ended))
	for i, a := range ended {
		ends[i] = endKey(a)
	}
	due, err := s.store.NoticesToShow(inv.env.Now(), holders, ends)
	if err != nil {
		return
	}
	inv.noticeEnded(slices.DeleteFunc(ended, func(a api.EndedAccess) bool { return !due[endKey(a)] }))
	soon = slices.DeleteFunc(soon, func(a api.EndingAccess) bool { return !due[a.Holder] })
	fixed := map[api.AccessEndLimitedBy]bool{}
	for _, a := range soon[:min(noticeNames, len(soon))] {
		name := a.Name
		if name == "" {
			name = a.Holder
		}
		inv.note("Notice: the access of %s %s.", output.Clean(name), accessEndText(a.Access))
		if a.Access.UnlessUsed {
			if byWorkspace(a.Access) {
				inv.note("  To keep it: use it, or kelso login --admin, then kelso devices keep %s. It has to be used that often from then on.", output.Clean(a.Holder))
				continue
			}
			inv.note("  To keep it: kelso login --admin, then kelso devices keep %s (with --until-ended, until you end it).", output.Clean(a.Holder))
			continue
		}
		if a.Access.LimitedBy != nil {
			fixed[*a.Access.LimitedBy] = true
		}
		inv.note("  To go on after that: %s", wayOn(a.Holder, s.cfg.Gateway))
	}
	if more := len(soon) - noticeNames; more > 0 {
		inv.note("Notice: others of your accesses that end soon: %d. The pages Devices and Apps show them: %s/devices", more, strings.TrimSuffix(s.cfg.Gateway, "/"))
	}
	if fixed[api.AccessEndLimitedByOperator] {
		inv.note("  An end that nobody chose is the longest time this kelso allows. Whoever runs it sees that with kelso-gateway admin access-limits show.")
	}
	if fixed[api.AccessEndLimitedByWorkspace] {
		inv.note("  An end that nobody chose is the longest time your workspace allows. Its admins set that.")
	}
}

// noticeOwnEnd is for an agent whose own access ends whether it is used or not. It isn't told of an end that its next call moves.
func (inv *invocation) noticeOwnEnd(me *api.Me) {
	s := inv.sess
	if me.Access == nil || !me.Access.Soon || me.Access.UnlessUsed || me.Access.EndsAt == nil {
		return
	}
	if due, err := s.store.OwnEndToTell(inv.env.Now()); err != nil || !due {
		return
	}
	inv.note("Notice: this access to kelso ends at %s, used or not. Tell the person you work for. To go on after that: %s",
		me.Access.EndsAt.Local().Format(time.RFC3339), wayOn(me.Principal, s.cfg.Gateway))
}

// endKey names one end of an access: a holder that gets a new access can end again.
func endKey(a api.EndedAccess) string {
	return a.Holder + " " + a.EndedAt.UTC().Format(time.RFC3339)
}

func (inv *invocation) noticeEnded(ended []api.EndedAccess) {
	gateway := inv.sess.cfg.Gateway
	for _, a := range ended[:min(noticeNames, len(ended))] {
		why := "it wasn't used for a while"
		if a.Reason == api.EndedAccessReasonAuthorizationExpired {
			why = "it reached a chosen end or the longest time that this kelso or your workspace allows"
		}
		inv.note("Notice: the access of %s ended at %s: %s.", output.Clean(cmp.Or(a.Name, a.Holder)), a.EndedAt.Local().Format(time.RFC3339), why)
		inv.note("  To go on: %s", wayOn(a.Holder, gateway))
	}
	if more := len(ended) - noticeNames; more > 0 {
		inv.note("Notice: others of your accesses that ended: %d. The home page names them: %s/", more, strings.TrimSuffix(gateway, "/"))
	}
}

// wayOn is what a person does about an access that ended, or will used or not: give it again.
func wayOn(holder, gateway string) string {
	switch {
	case strings.HasPrefix(holder, "agt_"):
		return "make a new login for the agent at " + strings.TrimSuffix(gateway, "/") + "/connect, and take it over with kelso agent import."
	case strings.HasPrefix(holder, "app_"):
		return "connect the app again, from the app."
	}
	return "kelso login, on that device."
}
