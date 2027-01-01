package approvals_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/mcpwire"
)

func TestAProductsActKeyAnswersOnlyItsPersonsExactServiceQuestion(t *testing.T) {
	for _, choice := range []struct {
		verdict  string
		name     string
		position int
	}{{"approve", "one-time", 1}, {"approve", "lasting", 2}, {"reject", "one-time", 1}, {"reject", "lasting", 2}} {
		t.Run(choice.verdict+" "+choice.name, func(t *testing.T) {
			verdict := choice.verdict
			w, h := serviceWorld(t)
			client := newManagedClient(w)
			w.svc = w.service(approvals.Config{Clients: client.decisions, MayChangeConnection: func(context.Context, core.Principal, core.ConnectionID) error { return nil }, QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }})
			p := client.token(w.ownerID, "owner")
			p.ActingUser = &core.ActingUser{ID: w.ownerID, ExternalID: "customer", StatedBy: client.app.App}
			call := client.ask("private input")
			call.by = p
			req := w.holdRequest(call)
			req.Summary = h.Summary
			req.Preview = h.Preview
			req.Service = h.Service
			req.Decision.Approvers.Users = []core.UserID{w.ownerID}
			a, err := w.svc.Hold(w.ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if a.ActingUser == nil || a.ActingUser.StatedBy != client.app.App {
				t.Fatal("service question lost the product's user statement")
			}
			one := choice.position
			st, err := w.svc.ServiceClientStatement(w.ctx, p, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &one}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := w.svc.ClientDecide(w.ctx, p, a.ID, client.sign(w.ownerID, st, verdict, nil))
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Decisions) != 1 || got.Decisions[0].ViaApp != client.app.App {
				t.Fatal("service decision lost its product record")
			}
			claimed, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			if claimed.Refusal != nil {
				t.Fatal("valid product response was refused at claim", claimed.Refusal)
			}
			if _, err := claimed.Again(w.ctx, nil); err != nil {
				t.Fatal("valid product response was refused before dispatch", err)
			}
			defer clear(claimed.Payload)
			defer clear(claimed.Reply)
			reply, err := mcpwire.ReadReply(claimed.Reply)
			if err != nil || len(reply.Answers) != 1 {
				t.Fatal("product decision lost its exact answer", err)
			}
			answer := reply.Answers[0]
			if verdict == "approve" && (answer.Action != "accept" || answer.Choice == nil || *answer.Choice != one) {
				t.Fatal("product's selected position changed")
			}
			if verdict == "reject" && (answer.Action != "decline" || answer.Choice != nil || !claimed.Declined) {
				t.Fatal("product's refusal invented a service choice")
			}
		})
	}
}
