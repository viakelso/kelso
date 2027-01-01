package pool

import (
	"bytes"
	"strconv"
	"testing"
	"time"
)

// InputDecision is the secret-free portion a session engine must preserve through retries.
type InputDecision struct {
	Generation   uint64
	Deadline     int64
	Status, Code string
	TriesLeft    uint32
	Number       []byte
}

// InputTarget supplies one personal session. Submit repeats the same sealed bytes for a repeated try id.
type InputTarget struct {
	Prepare func(id string) InputDecision
	Submit  func(id string, valid bool) InputDecision
	Restart func()
	Advance func(time.Duration)
	Live    func() bool
}

// RunSealedStaging covers the retry/resume contract shared by the pool and gateway session engine.
func RunSealedStaging(t *testing.T, makeTarget func(*testing.T) InputTarget) {
	t.Run("correct a secret in the same session", func(t *testing.T) {
		s := makeTarget(t)
		first := s.Prepare("first")
		if first.Status != "begun" || first.Generation == 0 || first.TriesLeft != 5 || len(first.Number) == 0 {
			t.Fatalf("prepare: %+v", first)
		}
		bad := s.Submit("first", false)
		if bad.Status != "retry" || bad.TriesLeft != 4 || bad.Generation != first.Generation {
			t.Fatalf("mistyped: %+v", bad)
		}
		again := s.Submit("first", false)
		if again.Status != bad.Status || again.Code != bad.Code || again.TriesLeft != bad.TriesLeft {
			t.Fatalf("retry changed: %+v", again)
		}
		second := s.Prepare("corrected")
		if second.Generation != first.Generation || second.Deadline != first.Deadline || second.TriesLeft != 4 {
			t.Fatalf("new try reset the attempt: %+v", second)
		}
		if got := s.Submit("corrected", true); got.Status != "staged" {
			t.Fatalf("corrected: %+v", got)
		}
		if s.Live() {
			t.Fatal("typed secret became live before activation")
		}
	})
	t.Run("restart after twelve minutes resumes an unspent try", func(t *testing.T) {
		s := makeTarget(t)
		first := s.Prepare("first")
		s.Advance(12 * time.Minute)
		s.Restart()
		resumed := s.Prepare("first")
		if resumed.Status != "begun" || resumed.Generation != first.Generation || resumed.Deadline != first.Deadline || resumed.TriesLeft != 5 || len(resumed.Number) == 0 || bytes.Equal(resumed.Number, first.Number) {
			t.Fatalf("resumed: %+v", resumed)
		}
		if got := s.Submit("first", true); got.Status != "staged" {
			t.Fatalf("resumed submission: %+v", got)
		}
	})
	t.Run("five service tries survive a restart", func(t *testing.T) {
		s := makeTarget(t)
		for i := 0; i < 5; i++ {
			id := strconv.Itoa(i)
			if got := s.Prepare(id); got.Status != "begun" || got.TriesLeft != uint32(5-i) {
				t.Fatalf("try %d: %+v", i, got)
			}
			got := s.Submit(id, false)
			if i < 4 && (got.Status != "retry" || got.TriesLeft != uint32(4-i)) || i == 4 && (got.Status != "failed" || got.Code != "tries_exhausted") {
				t.Fatalf("try %d: %+v", i, got)
			}
			if i == 2 {
				s.Restart()
			}
		}
	})
	t.Run("prepares do not extend thirty minutes", func(t *testing.T) {
		s := makeTarget(t)
		s.Prepare("first")
		s.Advance(29 * time.Minute)
		s.Prepare("second")
		s.Advance(time.Minute)
		if got := s.Prepare("third"); got.Status != "expired" {
			t.Fatalf("expiry: %+v", got)
		}
		if s.Live() {
			t.Fatal("expired input became live")
		}
	})
}

// ConfiguredInputTarget changes the non-secret form to a corrected server. The first server is also admitted;
// a failed sign-in there must not fix the whole session to that try's configuration.
type ConfiguredInputTarget struct {
	InputTarget
	CorrectServer func()
}

// RunConfiguredStaging covers per-try form binding shared by the pool and the gateway's form/session engine.
func RunConfiguredStaging(t *testing.T, makeTarget func(*testing.T) ConfiguredInputTarget) {
	t.Run("correct the server in the same session", func(t *testing.T) {
		s := makeTarget(t)
		first := s.Prepare("first")
		if first.Status != "begun" {
			t.Fatalf("prepare: %+v", first)
		}
		bad := s.Submit("first", false)
		if bad.Status != "retry" || bad.TriesLeft != 4 {
			t.Fatalf("failed sign-in: %+v", bad)
		}
		s.CorrectServer()
		if changed := s.Prepare("first"); changed.Status != "refused" || changed.Code != "binding_mismatch" {
			t.Fatalf("a try changed its server: %+v", changed)
		}
		s.Restart()
		next := s.Prepare("corrected")
		if next.Status != "begun" || next.Generation != first.Generation || next.Deadline != first.Deadline || next.TriesLeft != 4 || bytes.Equal(next.Number, first.Number) {
			t.Fatalf("corrected: %+v", next)
		}
		if got := s.Submit("corrected", true); got.Status != "staged" {
			t.Fatalf("corrected server sign-in: %+v", got)
		}
		if s.Live() {
			t.Fatal("a corrected server made the credential live")
		}
	})
}

// ServerPinTarget prepares an explicit reconnect after its first connection has been activated.
type ServerPinTarget struct {
	Connect   func() InputDecision
	Reconnect func(changedServer bool) InputDecision
}

// RunServerPin keeps a form from silently moving an existing account to another server's id namespace.
func RunServerPin(t *testing.T, makeTarget func(*testing.T) ServerPinTarget) {
	t.Run("another server needs a new connection", func(t *testing.T) {
		s := makeTarget(t)
		if got := s.Connect(); got.Status != "activated" {
			t.Fatalf("connect: %+v", got)
		}
		if got := s.Reconnect(false); got.Status != "begun" {
			t.Fatalf("reconnect: %+v", got)
		}
		if got := s.Reconnect(true); got.Status != "refused" || got.Code != "server_changed" {
			t.Fatalf("changed server: %+v", got)
		}
	})
}
