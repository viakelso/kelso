package browserhost

import (
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/clock"
)

func TestFakes(t *testing.T) { Run(t, Fakes) }

const wrongRule = "KELSO_TEST_WRONG_FAKE"

// A case that no wrong side fails proves nothing. Each of these fakes breaks one rule, and the case for it has to
// fail. That runs in a process of its own, because a failed case fails its test.
func TestWrongFakes(t *testing.T) {
	for _, c := range []struct{ rule, inCase string }{
		{trustsEqualNumber, "a restored gateway has the same number"},
		{staysBehind, "a restored gateway is behind"},
		{runsOnAfterConflict, "one number with two contents"},
		{knowsOnlyLastSession, "a session starts once"},
		{needsNoAnswer, "no lease before the first answer"},
		{takesAnyLength, "a lease is too long"},
		{takesAnyLength, "a lease of less than nothing"},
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
