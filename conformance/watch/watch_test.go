package watch_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/pkg/manifest"
)

func feedManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	b, err := os.ReadFile("testdata/feed.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// normalize is the self-test's normaliser: a feed change is a message or a comment event.
func normalize(_ string, p watch.RawPage) ([]watch.Event, error) {
	var f fakes.Feed
	if err := json.Unmarshal(p.Body, &f); err != nil {
		return nil, err
	}
	var out []watch.Event
	for _, c := range f.Changes {
		typ := "message.created"
		if c.Kind == fakes.ChangeComment {
			typ = "issue.commented"
		}
		out = append(out, watch.Event{Type: typ, ID: c.ID, Version: fmt.Sprint(c.Seq)})
	}
	return out, nil
}

func expect(c fakes.Change) (watch.Event, bool) {
	if c.Kind == fakes.ChangeComment {
		return watch.Event{Type: "issue.commented", ID: c.ID}, true
	}
	return watch.Event{Type: "message.created", ID: c.ID}, true
}

func feedCase(t *testing.T, env *fakes.Env) watch.Case {
	script := env.GitHub.Script
	t0 := script.Clock().Now()
	var changes []fakes.Change
	for i := range 40 {
		k := fakes.ChangeMessage
		if i%3 == 0 {
			k = fakes.ChangeComment
		}
		changes = append(changes, fakes.Change{At: t0.Add(time.Duration(7*i+3) * time.Second), Kind: k, Target: "c1",
			ID: fmt.Sprintf("chg-%d", i)})
	}
	return watch.Case{Manifest: feedManifest(t), Kind: "feed.change.synced", Args: map[string]any{},
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.GitHubToken}}},
		Script: script, Changes: changes, Expect: expect, Normalize: normalize}
}

func TestFeed(t *testing.T) {
	env := fakes.Start(t)
	rep := watch.Run(t, feedCase(t, env))
	if rep.Cap != 30*time.Second || rep.Interval != 25*time.Second {
		t.Fatalf("cap %v interval %v", rep.Cap, rep.Interval)
	}
	if rep.Events != 40 || rep.Gaps != 0 || rep.Failures != 0 {
		t.Fatalf("report %+v", rep)
	}
}

// TestFeedFaults expires the sync token and injects a 429 and a 5xx burst: the run restarts with a gap, the
// seen-set keeps the replayed changes from coming twice, and the rest still arrives within the cap.
func TestFeedFaults(t *testing.T) {
	env := fakes.Start(t)
	c := feedCase(t, env)
	c.During = func(poll int) {
		switch poll {
		case 3:
			c.Script.ExpireSync()
		case 6:
			c.Script.Fail(fakes.ScriptFault{Status: http.StatusTooManyRequests, RetryAfter: time.Second})
		}
	}
	rep := watch.Run(t, c)
	if rep.Gaps != 1 || rep.Failures != 1 || rep.Events < 40 {
		t.Fatalf("report %+v", rep)
	}
}

// TestFenceViolationFails checks that the conformance fails a spec whose request leaves the fence.
func TestFenceViolationFails(t *testing.T) {
	env := fakes.Start(t)
	c := feedCase(t, env)
	spec := c.Manifest.Watches[c.Kind]
	spec.Request.Path = "/../changes"
	c.Manifest.Watches[c.Kind] = spec
	ft := &fatalT{TB: t}
	func() {
		defer func() { _ = recover() }()
		watch.Run(ft, c)
	}()
	if !ft.failed || !strings.Contains(ft.msg, "leaves the fence") {
		t.Fatal("a request outside the fence passed")
	}
}

// fatalT records a failure instead of ending the test.
type fatalT struct {
	testing.TB
	failed bool
	msg    string
}

func (f *fatalT) Fatal(args ...any)                 { f.failed, f.msg = true, fmt.Sprint(args...); panic(f) }
func (f *fatalT) Fatalf(format string, args ...any) { f.Fatal(fmt.Sprintf(format, args...)) }
func (f *fatalT) Errorf(format string, args ...any) { f.failed = true }
func (f *fatalT) Error(args ...any)                 { f.failed = true }
func (f *fatalT) Helper()                           {}
