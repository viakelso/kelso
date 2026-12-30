package outbound_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// streamToken stores a token in the connection's stream slot (`kelso-broker credential set --slot stream`).
func (w *world) streamToken(con, secret string) (state.Committed, error) {
	return w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotStream,
		Kind: store.KindToken, Secret: []byte(secret)})
}

// slackCalls counts the requests of each Slack API method sent with a token of the given prefix.
func (w *world) slackCalls(method, prefix string) int {
	n := 0
	for _, r := range w.env.Requests(fakes.HostSlack) {
		if r.Path == "/api/"+method && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+prefix) {
			n++
		}
	}
	return n
}

// TestSlackStreamSlotProbe: Slack's app-level token (the stream slot) names no account, so it is checked with the
// stream's connect call (apps.connections.open), never with auth.test, and it neither sets nor is compared with the
// pin. Regression: auth.test with the app-level token answered another identity and the slot was refused
// account_mismatch.
func TestSlackStreamSlotProbe(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	con := w.connection("slack", false)
	if _, err := w.token(con, fakes.SlackBotToken); err != nil {
		t.Fatal(err)
	}
	pin := fakes.SlackTeamID + ":" + fakes.SlackBotUserID
	c, err := w.streamToken(con, fakes.SlackAppToken)
	if err != nil || c.Account.ID != "" || c.Version != 1 {
		t.Fatalf("stream slot: %+v %v", c, err)
	}
	if w.slackCalls("apps.connections.open", "xapp-") != 1 || w.slackCalls("auth.test", "xapp-") != 0 {
		t.Fatalf("probe calls: connections.open %d, auth.test %d", w.slackCalls("apps.connections.open", "xapp-"),
			w.slackCalls("auth.test", "xapp-"))
	}
	if rec, _, _ := w.state.Record(con); rec.Account != pin {
		t.Fatalf("pin %q, want %q", rec.Account, pin)
	}
	// Check probes the stored stream credential the same way.
	if c, err := w.state.Check(w.ctx, con, brokerlocal.SlotStream); err != nil || c.Account.ID != "" || c.Version != 1 {
		t.Fatalf("check: %+v %v", c, err)
	}
	// A bot token isn't an app-level token: connections.open refuses it (not_allowed_token_type), so the slot keeps
	// the app-level token.
	if _, err := w.streamToken(con, fakes.SlackBotToken); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
		t.Fatalf("bot token in the stream slot: %v", err)
	}
	cred, err := w.st.Credential(w.ctx, con, brokerlocal.SlotStream)
	if err != nil || string(cred.SecretUnsent()) != fakes.SlackAppToken || cred.Version != 1 {
		t.Fatalf("stream credential changed: v%d %v", cred.Version, err)
	}

	// The stream slot set first pins nothing; the bot token then sets the pin.
	con2 := w.connection("slack", true)
	if c, err := w.streamToken(con2, fakes.SlackAppToken); err != nil || c.Account.ID != "" {
		t.Fatalf("stream slot first: %+v %v", c, err)
	}
	if rec, _, _ := w.state.Record(con2); rec.Account != "" {
		t.Fatalf("the stream slot pinned %q", rec.Account)
	}
	if c, err := w.token(con2, fakes.SlackBotToken); err != nil || c.Account.ID != pin {
		t.Fatalf("bot token after the stream slot: %+v %v", c, err)
	}
}
