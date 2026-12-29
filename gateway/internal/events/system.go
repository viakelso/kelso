package events

import (
	"context"
	"fmt"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/latency"
)

// System implements core.EventSink: one of kelso's own events (13 Events) for the subscriptions that added its type
// and whose owner is in the audience:
//
//   - aud.Root: subscriptions of that chain root; with aud.Owner, exactly that owner's; with aud.Request, only those
//     it reaches (an app's subscriptions get only that app's requests, an agent's only its chain's);
//   - aud.Admins with aud.Scope: every subscription that added the type, delivered only to a reader that holds the
//     scope at delivery time (a reader without it skips the event, which stays queued for one with it).
//   - aud.Reach: every subscription that added the type and whose owner (chain root, client) Reach accepts, with
//     aud.ReachScope as the delivery scope, if any (connection.state.changed: none, the emitter's Reach applies who
//     may see the connection, and delivery checks the reader's scopes and connection limits, which differ between
//     tokens of one owner; approval.* for an app's approval inbox: approvals:read_all, and delivery asks
//     QueueConfig.Approvals whether the reader still sees the approval).
//
// approval.* events sent to a root audience need approvals:read at delivery (least privilege). The admin branch
// keeps its own admin scope instead: an event carries one visibility scope, and no caller sends approval.* to an
// admin audience. A subscription in both audiences gets one copy, without the admin scope (approvals:read when the
// type is approval.*). data holds ids and codes, never content. The event is best effort: it runs in its own transaction after the caller's commit, errors are logged (ids only) and returned
// for tests, and the caller's action stands either way.
func (s *Queue) System(ctx context.Context, wsp core.WorkspaceID, aud core.Audience, typ, subject string, data map[string]any) error {
	err := s.system(ctx, wsp, aud, typ, subject, data)
	if err != nil {
		s.cfg.Log.Warn("events: system event not queued", "type", typ, "subject", subject, "err", err.Error())
	}
	return err
}

// approvalTypes prefixes the system events that need approvals:read (core.ScopeApprovalsRead) at delivery.
const approvalTypes = "approval."

func (s *Queue) system(ctx context.Context, wsp core.WorkspaceID, aud core.Audience, typ, subject string, data map[string]any) error {
	if !latency.IsSystemType(typ) {
		return kelso.New(problem.InvalidInput, "system event type")
	}
	if aud.Root == "" && (!aud.Admins || aud.Scope == "") && aud.Reach == nil {
		return nil
	}
	ev, err := systemEvent(typ, subject, data, s.now())
	if err != nil {
		return err
	}
	if len(ev.Body) > MaxEventBytes {
		return kelso.New(problem.InvalidInput, "system event data")
	}
	var woken []core.SubscriptionID
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		woken = woken[:0]
		subs, err := q.SubsForSystemType(ctx, string(wsp), typ)
		if err != nil {
			return err
		}
		for _, sb := range subs {
			var scope *string
			switch {
			case aud.Root != "" && sb.RootPrincipalID == string(aud.Root) &&
				(aud.Owner == nil || (aud.Owner.Root == aud.Root && aud.Owner.Client == sb.Client)) &&
				aud.Request.Reaches(sb.Client):
				if strings.HasPrefix(typ, approvalTypes) {
					sc := core.ScopeApprovalsRead
					scope = &sc
				}
			case aud.Admins && aud.Scope != "":
				sc := aud.Scope
				scope = &sc
			case aud.Reach != nil && aud.Reach(core.PrincipalID(sb.RootPrincipalID), sb.Client):
				if aud.ReachScope != "" {
					sc := aud.ReachScope
					scope = &sc
				}
			default:
				continue
			}
			rows, err := q.SubGetForUpdate(ctx, string(wsp), sb.ID)
			if err != nil {
				return err
			}
			if len(rows) != 1 {
				continue
			}
			if err := s.enqueueLocked(ctx, q, wsp, rows[0], []core.QueuedEvent{ev}, scope); err != nil {
				return fmt.Errorf("events: system event for %s: %w", sb.ID, err)
			}
			woken = append(woken, core.SubscriptionID(sb.ID))
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range woken {
		s.hub.wake(wsp, id)
	}
	return nil
}
