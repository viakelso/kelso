package app

import (
	"context"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// noticeWait bounds the notice: the person already has the result of their command.
const noticeWait = 3 * time.Second

// noticeEndingAccesses tells a person at a terminal, at most once a day for each, which of their accesses end soon (05 The clock). The
// gateway names them only to the person, so an agent's profile says nothing. A failure is silent: the command itself worked.
func (inv *invocation) noticeEndingAccesses(ctx context.Context) {
	s := inv.sess
	if s == nil || !inv.env.StdoutTTY {
		return
	}
	if t, err := s.tokens.Load(ctx); err != nil || t == nil {
		return // the command signed out
	}
	if due, err := s.store.NoticeDue(inv.env.Now()); err != nil || !due {
		return
	}
	ctx, stop := context.WithTimeout(ctx, noticeWait)
	defer stop()
	r, err := s.api().GetMeWithResponse(ctx)
	if err != nil || r.JSON200 == nil {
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
	due, err := s.store.NoticesToShow(inv.env.Now(), holders)
	if err != nil {
		return
	}
	fixed := false
	for _, a := range soon {
		if !due[a.Holder] {
			continue
		}
		name := a.Name
		if name == "" {
			name = a.Holder
		}
		inv.note("Notice: the access of %s %s.", output.Clean(name), accessEndText(a.Access))
		if a.Access.UnlessUsed {
			inv.note("  To keep it: kelso login --admin, then kelso devices keep %s (with --until-ended, until you end it).", output.Clean(a.Holder))
			continue
		}
		fixed = true
		inv.note("  %s", wayOn(a.Holder, s.cfg.Gateway))
	}
	if fixed {
		inv.note("  An end that nobody chose is the longest time this kelso allows. Whoever runs it sees that with kelso-gateway admin access-limits show.")
	}
}

// wayOn is what a person does about an access that ends used or not: give it again.
func wayOn(holder, gateway string) string {
	switch {
	case strings.HasPrefix(holder, "agt_"):
		return "To go on after that: make a new login for the agent at " + strings.TrimSuffix(gateway, "/") + "/connect, and take it over with kelso agent import."
	case strings.HasPrefix(holder, "app_"):
		return "To go on after that: connect the app again, from the app."
	}
	return "To go on after that: kelso login, on that device."
}
