package browserhost

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/pkg/clock"
)

func TestFakes(t *testing.T) { Run(t, Fakes) }

// A frame that a case forges comes after the host's Hello, however long that takes. Before it, the gateway would end the
// connection, and nobody would ever send the frame again.
func TestForgedFrameWaitsForTheHello(t *testing.T) {
	c := clock.NewFake(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	w := &world{T: t, clock: c, gw: NewFakeGateway(t, c)}
	w.link = newLink(t, w.gw)
	p, _ := w.gw.Profiles()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := dial(ctx, browserhostv1connect.NewLinkClient(w.link.client, w.link.url))
	if err := s.Send(nil); err != nil { // the connection without a frame
		t.Fatal(err)
	}
	go func() {
		w.until("connected", func() bool {
			w.link.toGateway.mu.Lock()
			defer w.link.toGateway.mu.Unlock()
			return w.link.toGateway.send != nil
		})
		time.Sleep(50 * time.Millisecond) // too short only hides a fault
		_ = s.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: &v1.Hello{}}})
	}()
	w.link.toGateway.forge(w, &v1.HostFrame{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: []*v1.Event{
		{Sequence: 1, ProfileId: p, Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{}}}}}}})
	w.until("the event is stored", func() bool { return len(w.gw.Stored()) == 1 })
}

const wrongRule = "KELSO_TEST_WRONG_FAKE"

// A case that no wrong side fails proves nothing. Each of these fakes breaks one rule, and the case for it has to
// fail. That runs in a process of its own, because a failed case fails its test.
func TestWrongFakes(t *testing.T) {
	for _, c := range []struct{ rule, inCase string }{
		{trustsEqualNumber, "a restored gateway has the same number"},
		{staysBehind, "a restored gateway is behind"},
		{freesAfterLease, "the host is cut off"},
		{freesAfterLease, "the gateway restarts"},
		{runsOnAfterConflict, "one number with two contents"},
		{knowsOnlyLastSession, "a session starts once"},
		{needsNoAnswer, "no lease before the first answer"},
		{takesAnyLength, "a lease is too long"},
		{cutsLongLease, "a lease is too long"},
		{takesAnyLength, "a lease of less than nothing"},
		{waitsForever, "the gateway never answers"},
		{keepsQuestions, "half of the answers get lost"},
		{staysOnSilentLink, "the gateway never answers"},
		{keepsOldHosts, "other hosts in a hand-over"},
		{keepsQuestions, "sessions end with questions open"},
		{takesLateYes, "a yes comes after the lease"},
		{takesEarlierAnswer, "a lease answer crosses two hand-overs"},
		{renewsEarlierNumber, "a question for an earlier number"},
		{givesEarlierToken, "a token from before a person had control"},
		{confirmsRefused, "a refused event isn't confirmed"},
		{refusesGap, "a restored gateway has lost events"},
		{refusesLostSession, "a restored gateway has lost a session with an event"},
		{refusesLostProfile, "events of what the gateway doesn't know"},
		{refusesUnknownKind, "events of what the gateway doesn't know"},
		{takesOthersSession, "a refused event isn't confirmed"},
		{trustsOldCopy, "the host comes back with an old copy"},
		{startsUnconfirmed, "the host comes back with an old copy"},
	} {
		t.Run(c.rule+", "+c.inCase, func(t *testing.T) {
			t.Parallel()
			run := func(rule string) string {
				cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestWrongFake$/^"+strings.ReplaceAll(c.inCase, " ", "_")+"$") //nolint:gosec // this test
				cmd.Env = append(os.Environ(), wrongRule+"="+rule)
				out, _ := cmd.CombinedOutput() // the words in it say more than the exit code
				return string(out)
			}
			result := func(word string) string {
				return "--- " + word + ": TestWrongFake/" + strings.ReplaceAll(c.inCase, " ", "_")
			}
			if out := run("none"); !strings.Contains(out, result("PASS")) {
				t.Fatalf("the case fails with fakes that break no rule:\n%s", out)
			}
			if out := run(c.rule); !strings.Contains(out, result("FAIL")) {
				t.Errorf("not caught:\n%s", out)
			} else {
				t.Logf("%s", out)
			}
		})
	}
}

// TestWrongFake is the other process of TestWrongFakes.
func TestWrongFake(t *testing.T) {
	rule := os.Getenv(wrongRule)
	if rule == "" {
		t.Skip("TestWrongFakes runs it")
	}
	if rule != "none" {
		patience = 3 * time.Second // it waits for what never happens
	}
	Run(t, Sides{
		Gateway: func(t *testing.T, c *clock.Fake) Gateway {
			g := NewFakeGateway(t, c)
			g.wrong = rule
			return g
		},
		Host: func(t *testing.T, c *clock.Fake, url string, client *http.Client) Host {
			return newFakeHost(t, c, url, client, rule)
		},
	})
}
