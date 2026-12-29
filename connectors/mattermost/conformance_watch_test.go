package mattermost_test

import (
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
)

// TestGenericWatchConformance runs mattermost.post.created's poll spec (a since cursor in unix milliseconds, posts
// listed as the members of an object in the order of its "order" array) through the broker's poll executor
// (pkg/pollspec) against the fake by polls alone (no stream), at the slowest pace the chat cap allows: each new post
// of the watched channel, thread replies included, arrives once within the cap; a post in another channel and a
// later edit of an earlier post are not reported; no request leaves the fence or the read routes.
func TestGenericWatchConformance(t *testing.T) {
	env := fakes.Start(t)
	s := env.Mattermost.Script
	s.Advance(10 * time.Minute) // past the fixtures' posts
	t0 := s.Clock().Now()
	changes := []fakes.Change{
		{At: t0.Add(7 * time.Second), Kind: fakes.ChangeMessage, Target: sq, ID: "kelsopost00000000000000201", Data: map[string]any{"message": "first"}},
		{At: t0.Add(20 * time.Second), Kind: fakes.ChangeMessage, Target: prv, ID: "kelsopost00000000000000202", Data: map[string]any{"message": "not watched"}},
		{At: t0.Add(31 * time.Second), Kind: fakes.ChangeMessage, Target: sq, ID: "kelsopost00000000000000203",
			Data: map[string]any{"message": "a reply", "root_id": "kelsopost00000000000000201"}},
		{At: t0.Add(61 * time.Second), Kind: fakes.ChangeMessage, Target: sq, ID: "kelsopost00000000000000204", Data: map[string]any{"message": "last"}},
		{At: t0.Add(61*time.Second + time.Millisecond), Kind: fakes.ChangeMessage, Target: sq, ID: "kelsopost00000000000000205", Data: map[string]any{"message": "right after"}},
		// An edit after the connector's creation window brings the post back in the since listing, but not as new.
		// (An edit within the window repeats the post's event, with the same id, which the gateway's dedupe absorbs.)
		{At: t0.Add(7*time.Minute + 8*time.Second), Kind: fakes.ChangeUpdate, Target: sq, ID: "kelsopost00000000000000201", Data: map[string]any{"message": "first, edited"}},
	}
	rep := watch.Run(t, watch.Case{Manifest: loadManifest(t), Config: map[string]string{"host": fakes.HostMattermost},
		Kind: mattermost.KindPostCreated, Args: srcArgs,
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.MattermostToken}}},
		Script: s, Changes: changes, Prime: true,
		Expect: func(c fakes.Change) (watch.Event, bool) {
			return watch.Event{Type: "message.created", ID: c.ID}, c.Kind == fakes.ChangeMessage && c.Target == sq
		},
		Normalize: func(_ string, p watch.RawPage) ([]watch.Event, error) {
			evs, err := mattermost.PostCreated.Normalize(watchCtx(t), kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body, Args: srcArgs})
			if err != nil {
				return nil, err
			}
			out := make([]watch.Event, 0, len(evs))
			for _, e := range evs {
				out = append(out, watch.Event{Type: e.Type, ID: e.Subject.ID})
			}
			return out, nil
		}})
	if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != 4 {
		t.Fatalf("report %+v", rep)
	}
}
