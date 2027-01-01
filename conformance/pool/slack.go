package pool

import "testing"

// SlackSelectionTarget connects either the shared bot or a person's account, without exposing credentials.
// Owners are logical names so gateway and broker adapters can use their own user ids.
type SlackSelectionTarget struct {
	Connect func(person bool, owner string) StagingDecision
}

// RunSlackSelection preserves personal ownership without making the bot refusal a dead end for other people.
func RunSlackSelection(t *testing.T, makeTarget func(*testing.T) SlackSelectionTarget) {
	s := makeTarget(t)
	if got := s.Connect(false, "first"); got.Status != "activated" {
		t.Fatalf("first bot connection: %+v", got)
	}
	if got := s.Connect(false, "second"); got.Code != "already_connected" || got.Status == "activated" {
		t.Fatalf("somebody else's bot: %+v", got)
	}
	if got := s.Connect(true, "second"); got.Status != "activated" {
		t.Fatalf("personal alternative: %+v", got)
	}
}
