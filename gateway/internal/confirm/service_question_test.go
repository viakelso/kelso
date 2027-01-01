package confirm_test

import (
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/mcpwire"
)

func TestAServiceQuestionUsesTheConnectionsProviderConfirmationWithoutAnotherPasskey(t *testing.T) {
	w := upstreamWorld(t, opts{})
	pending := mcpwire.Pending{V: 1, Continuation: strings.Repeat("12", 16), QuestionDigest: strings.Repeat("34", 32), Deadline: w.clock.Now().Add(time.Hour).UnixMilli(), Questions: []mcpwire.Question{{Message: "Allow this request?", Choices: []mcpwire.Choice{{Label: "Once", Lifetime: "once"}}}}}
	a := w.holdWith("exact content", func(h *core.HoldRequest) {
		h.Summary = "The service asks for a person's response"
		h.Preview = kit.Preview{}
		h.Service = &core.ServiceHold{Question: core.ServiceQuestion{Broker: broker, Slot: "default", Pending: pending}, Payload: []byte(`{"journal":"private state"}`)}
	})
	zero := 0
	st, err := w.apr.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
	if err != nil {
		t.Fatal(err)
	}
	if st.Method != core.ConfirmUpstream || st.Floor {
		t.Fatal("service question imposed another confirmation method")
	}
	if err := w.callback(w.confirmAs(w.owner, st.ChallengeID, strong("owner"))); err != nil {
		t.Fatal(err)
	}
	if w.status(a.ID) != core.ApprovalApproved {
		t.Fatal("provider confirmation did not approve the bound response")
	}
	cl, err := w.apr.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	reply, err := mcpwire.ReadReply(cl.Reply)
	if err != nil || len(reply.Answers) != 1 || reply.Answers[0].Choice == nil || *reply.Answers[0].Choice != zero {
		t.Fatal("provider confirmation lost its selected response", err)
	}
}
