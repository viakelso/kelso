package opruntime_test

import (
	"encoding/json"
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/google"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// TestLiveCheckRefusesAGrant: the live check is asked for each grant, so it can stop a run between two of them. Its
// refusal keeps its code on every way to a service, also where op code or Describe makes something else of a failed
// read, and nothing more is sent. A write that began before says that it broke off.
func TestLiveCheckRefusesAGrant(t *testing.T) {
	type ran struct {
		err       error
		brokenOff bool
		sent      int
	}
	upload := func(t *testing.T) ran {
		e := newUpEnv(t)
		def, op, d, in, err := e.describe(t, upInput)
		if err != nil {
			t.Fatal(err)
		}
		res, err := e.run(t, in, def, op, d, "")
		return ran{err, res.BrokenOff, len(e.up.reqs) + len(e.router.Requests)}
	}
	for name, c := range map[string]struct {
		after     int
		run       func(t *testing.T) ran
		brokenOff bool
	}{
		"first request": {0, func(t *testing.T) ran {
			e := newEnv(t)
			_, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
			return ran{err: err, sent: len(e.router.Requests)}
		}, false},
		"third request of a page": {2, func(t *testing.T) ran {
			e := newCapEnv(t, google.Connector(), googleManifest(t), gmailAnswer(t))
			_, err := e.run(t, "google.message.search", `{"q":"in:inbox","limit":5}`, core.OutcomeAllow)
			return ran{err: err, sent: e.sent()}
		}, false},
		"declared read": {0, func(t *testing.T) ran {
			e := newEnv(t)
			def, op, err := e.cat.Resolve(t.Context(), principal, "gh", "github.issue.create", 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = e.rt.Describe(t.Context(), principal, def, op, json.RawMessage(`{"owner":"acme","name":"api","title":"t"}`))
			return ran{err: err, sent: len(e.router.Requests)}
		}, false},
		"declared read of a message": {0, func(t *testing.T) ran {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			res, err := e.run(t, "mail.message.trash", `{"id":"INBOX/9/4"}`, core.OutcomeAllow)
			return ran{err, res.BrokenOff, e.sent()}
		}, false},
		"bytes of a download": {2, func(t *testing.T) ran {
			e := newDLEnv(t, dlOpts{})
			_, err := e.call(t, t.Context(), dlInput("inline"), "")
			return ran{err: err, sent: len(e.router.Requests) + e.streams.sent()}
		}, false},
		"upload":           {0, upload, false},
		"after the upload": {1, upload, true},
		"mail": {0, func(t *testing.T) ran {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			res, err := e.runApproved(t, "mail.message.send", sendInput)
			return ran{err, res.BrokenOff, len(e.router.Requests)}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			refusing = &refusal{after: c.after, err: kelso.New(problem.AppStopped, "")}
			t.Cleanup(func() { refusing = nil })
			got := c.run(t)
			var ke *kelso.Error
			if !errors.As(got.err, &ke) || ke.Code != problem.AppStopped ||
				got.brokenOff != c.brokenOff || got.sent != c.after {
				t.Fatalf("%v, broken off %v, %d sent; want app_stopped, %v, %d", got.err, got.brokenOff, got.sent,
					c.brokenOff, c.after)
			}
		})
	}
	// A key that can't sign is kelso's own fault, not a refusal.
	refusing = &refusal{err: errors.New("key store down")}
	t.Cleanup(func() { refusing = nil })
	_, err := newEnv(t).run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
	if ke := (*kelso.Error)(nil); !errors.As(err, &ke) || ke.Code != problem.Internal {
		t.Errorf("a signer fault: %v", err)
	}
}
