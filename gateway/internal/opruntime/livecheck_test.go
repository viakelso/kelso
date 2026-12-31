package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// TestLiveCheckRefusesAGrant: the live check is asked for each grant, so it can stop a run between two of them. Its
// refusal keeps its code on every way to a service, also where op code or Describe makes something else of a failed
// read, and nothing more is sent. A write that began before says that it broke off. The check gets the caller on each way:
// their access and the number of stops it carries are what it compares.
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
		"raw request": {0, func(t *testing.T) ran {
			e := newEnv(t)
			_, err := e.rt.Run(t.Context(), core.RunRequest{Call: "call_1", DH: [32]byte{1},
				Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}},
				Descriptor: core.Descriptor{Workspace: "wsp_t", Principal: principal, Tier: core.TierHTTP,
					Connection: core.ConnectionRef{ID: "con_gh", Label: "gh", Connector: "github", Scope: "shared"},
					Op:         &core.OpRef{ID: "github.http.read", Version: 1, Kind: "read"}},
				Raw: &core.RawRequest{Method: "GET", URL: "https://api.github.com/user", RH: make([]byte, 32), GrantOp: "http.raw", GrantKind: "read"}})
			return ran{err: err, sent: len(e.router.Requests)}
		}, false},
		"tool of an MCP server": {0, func(t *testing.T) ran {
			e := newEnv(t)
			_, err := e.rt.Run(t.Context(), core.RunRequest{Call: "call_1", DH: [32]byte{1},
				Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}},
				Descriptor: core.Descriptor{Workspace: "wsp_t", Principal: principal, Tier: core.TierMCP,
					Connection: core.ConnectionRef{ID: "con_gh", Label: "gh", Connector: "github", Scope: "shared"},
					Op:         &core.OpRef{ID: "github.mcp.write", Version: 1, Kind: "write"},
					MCP:        &core.MCPRef{Server: "github", Tool: "create_issue", Class: "write"}},
				MCP: &core.MCPCall{Server: "github", Tool: "create_issue", Arguments: json.RawMessage(`{}`), TDH: make([]byte, 32), AH: make([]byte, 32)}})
			return ran{err: err, sent: len(e.router.Requests)}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			refusing = &refusal{after: c.after, err: kelso.New(problem.AppStopped, "")}
			signsFor = nil
			t.Cleanup(func() { refusing = nil })
			got := c.run(t)
			if len(signsFor) == 0 {
				t.Error("no signer was asked for")
			}
			for _, by := range signsFor {
				if by.Scopes = principal.Scopes; !reflect.DeepEqual(by, principal) { // the ways need different scopes
					t.Errorf("signed for %+v, not for the caller", by)
				}
			}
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

// A write whose answer never came stays an unknown outcome when the live check refuses the read that would clear it up: whoever
// reads "stopped" or "try again" would make a second draft after the start.
func TestALostWriteStaysUnknown(t *testing.T) {
	mf, err := manifests.Get("slack", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	const answered = `{"ok":false,"error":"internal_error"}`
	for name, refused := range map[string]*kelso.Error{
		"stopped":             kelso.New(problem.AppStopped, ""),
		"stopped and started": kelso.New(problem.Conflict, core.StoppedSince),
		"nobody can say":      core.CheckUnavailable(nil),
	} {
		for _, lost := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				e := newCapEnv(t, slack.Connector(), m, func(_, path string) string {
					if !strings.HasSuffix(path, "/chat.scheduleMessage") {
						t.Errorf("sent %s", path)
					}
					return answered
				})
				if answer := e.router.Func; lost {
					e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
						_, _ = answer(req)
						return core.ExecResult{}, context.DeadlineExceeded
					}
				}
				refusing = &refusal{after: 1, err: refused}
				t.Cleanup(func() { refusing = nil })
				def, op, err := e.cat.Resolve(t.Context(), principal, e.conn, "slack.draft.create", 0)
				if err != nil {
					t.Fatal(err)
				}
				in := json.RawMessage(`{"channel":"C0KELSOGEN","text":"hi"}`)
				d, _, err := e.rt.Describe(t.Context(), principal, def, op, in)
				if err != nil {
					t.Fatal(err)
				}
				res, err := e.rt.Run(t.Context(), core.RunRequest{Call: "call_1", Descriptor: d, Def: def, Op: op, Input: in, DH: [32]byte{1},
					Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}}})
				if len(res.Grants) != 1 {
					t.Fatalf("%d grants, %v", len(res.Grants), err)
				}
				var ke *kelso.Error
				if !errors.As(err, &ke) || (ke.Code == problem.UnknownOutcome) != lost || lost && ke.RetryAfter != 0 || res.BrokenOff == lost {
					t.Fatalf("answer lost %v: %v, broken off %v", lost, err, res.BrokenOff)
				}
			})
		}
	}
}

// The same when what the stop refuses is a further request of the run itself, and op code passed over the first.
func TestALostWriteAndARefusedRequest(t *testing.T) {
	for _, lost := range []bool{true, false} {
		c := loopConnector()
		c.Ops[1] = kit.Op[loopIn, loopOut]{ID: "loop.thing.touch", Version: 1, Title: "Touch things", Summary: "Touch {n}",
			Preview: func(_ kit.Ctx, _ loopIn) (kit.Preview, error) { return kit.Preview{Text: "t"}, nil },
			Run: func(ctx kit.Ctx, _ loopIn) (loopOut, error) {
				_ = ctx.Do(ctx.Request("POST", "/things/{id}", kit.Path("1")), &struct{}{})
				return loopOut{}, ctx.Do(ctx.Request("POST", "/things/{id}", kit.Path("2")), &struct{}{})
			}}
		e := newCapEnv(t, c, loopManifest(), func(string, string) string { return `{}` })
		if answer := e.router.Func; lost {
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				_, _ = answer(req)
				return core.ExecResult{}, context.DeadlineExceeded
			}
		}
		refusing = &refusal{after: 1, err: kelso.New(problem.AppStopped, "")}
		t.Cleanup(func() { refusing = nil })
		_, err := e.run(t, "loop.thing.touch", `{"n":2}`, core.OutcomeAllow)
		want := problem.AppStopped
		if lost {
			want = problem.UnknownOutcome
		}
		if kelso.CodeOf(err) != want || e.sent() != 1 {
			t.Errorf("answer lost %v: %v, %d sent; want %s", lost, err, e.sent(), want)
		}
	}
}
