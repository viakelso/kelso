package tokens_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
)

type offerAuditBarrier struct {
	core.AuditLog
	event   string
	entered chan struct{}
	release chan struct{}
}

func (b *offerAuditBarrier) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	if e.Event == b.event {
		close(b.entered)
		select {
		case <-b.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.AuditLog.Append(ctx, q, e)
}

// A successful withdrawal or decline cannot be followed by acceptance of the same offer. Replacing it also invalidates the old id.
func TestOfferDecisionsHaveOneWinner(t *testing.T) {
	for _, decision := range []string{"withdraw", "decline", "replace"} {
		for _, acceptFirst := range []bool{false, true} {
			name := decision + " first"
			if acceptFirst {
				name = "accept before " + decision
			}
			t.Run(name, func(t *testing.T) {
				barrier := &offerAuditBarrier{entered: make(chan struct{}), release: make(chan struct{})}
				release := sync.OnceFunc(func() { close(barrier.release) })
				defer release()
				e := setupDeps(t, func(d *tokens.Deps) { barrier.AuditLog = d.Audit; d.Audit = barrier })
				o := e.offeredAgent()
				req := core.AgentOfferAnswer{Offer: o.offer.ID}
				shown := e.confirming(e.svc.AgentAcceptStepUpDetails(e.ctx, e.admin(), o.offer.Agent, req))
				ctx, cancel := context.WithTimeout(shown, time.Minute)
				defer cancel()
				waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
				defer waitCancel()
				choice := core.AgentOfferRequest{Choice: core.ConnectionChoice{Connections: []string{o.work}}}
				ownShown := e.confirming(e.svc.AgentOfferStepUpDetails(e.ctx, e.web(o.ada), o.offer.Agent, choice))
				other := func() error {
					switch decision {
					case "withdraw":
						return e.svc.WithdrawAgentOffer(ownShown, e.web(o.ada), o.offer.Agent)
					case "decline":
						return e.svc.DeclineAgentOffer(ownShown, e.admin(), o.offer.Agent, o.offer.ID)
					default:
						_, err := e.svc.OfferAgent(ownShown, e.web(o.ada), o.offer.Agent, choice)
						return err
					}
				}
				accepted, decided := make(chan error, 1), make(chan error, 1)
				accept := func() { _, err := e.svc.AcceptAgentOffer(ctx, e.admin(), o.offer.Agent, req); accepted <- err }
				db := storetest.Open(t, e.db.AppDSN)
				var waiting bool
				if acceptFirst {
					e.exec(`INSERT INTO subscriptions (workspace_id, id, root_principal_id, client, key_wdek, key_kref)
       VALUES ($1, 'sub_barrier', $2, $3, '\x00', 'k')`, string(e.wsp), string(o.ada), string(o.offer.Agent))
					held := storetest.Uncommitted(t, e.db, `SELECT id FROM subscriptions WHERE id = 'sub_barrier' FOR UPDATE`)
					defer held.Rollback()
					go accept()
					if !db.WaitBlockedN(waitCtx, 1) {
						t.Fatal("acceptance didn't reach the subscription barrier")
					}
					go func() { decided <- other() }()
					waiting = db.WaitBlockedN(waitCtx, 2)
					held.Rollback()
				} else {
					barrier.event = "agent.offer_closed"
					if decision == "replace" {
						barrier.event = "agent.offered"
					}
					go func() { decided <- other() }()
					select {
					case <-barrier.entered:
					case <-ctx.Done():
						t.Fatal("the first decision didn't reach its commit barrier")
					}
					go accept()
					waiting = db.WaitBlockedN(waitCtx, 1)
					release()
				}
				aerr, derr := <-accepted, <-decided
				if !waiting {
					t.Error("the second decision didn't wait for the first")
				}
				if acceptFirst {
					want := problem.Conflict
					if decision == "replace" {
						want = problem.NotFound
					}
					if aerr != nil || code(derr) != want {
						t.Fatalf("accept: %v; %s: %v, want %s", aerr, decision, derr, want)
					}
				} else if derr != nil || code(aerr) != problem.Conflict {
					t.Fatalf("%s: %v; accept: %v", decision, derr, aerr)
				}
				agents, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin())
				wantAgents := 0
				if acceptFirst {
					wantAgents = 1
				}
				if err != nil || len(agents) != wantAgents {
					t.Fatal("the agent's ownership doesn't agree with the winning decision")
				}
				if decision == "replace" && !acceptFirst {
					list, err := e.svc.ListAgentOffers(e.ctx, e.admin())
					if err != nil || len(list) != 1 || list[0].ID == o.offer.ID {
						t.Fatal("the replacement offer was consumed as the old one")
					}
				}
			})
		}
	}
}
