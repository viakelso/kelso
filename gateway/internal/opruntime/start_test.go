package opruntime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"viakelso.com/kelso/api/problem"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
)

// Every request of a call's own is recorded before a broker gets it, whichever way it is sent, and one that can't be
// recorded isn't sent. A call that sent nothing may be repeated. The outcome of a write that had sent something is unknown,
// and nobody is told when to try again.
func TestNoRequestLeavesUnrecorded(t *testing.T) {
	type started = func(context.Context, core.BrokerID, []byte) error
	type sent = func() []core.ExecRequest
	for name, start := range map[string]func(t *testing.T) (run func(started) (core.RunResult, error), out sent){
		"an upload over HTTP and a request": func(t *testing.T) (func(started) (core.RunResult, error), sent) {
			e := newUpEnv(t)
			def, op, d, in, err := e.describe(t, upInput)
			if err != nil {
				t.Fatal(err)
			}
			return func(s started) (core.RunResult, error) {
					return e.rt.Run(core.WithCall(context.Background(), "call_up"), core.RunRequest{Call: "call_up", Descriptor: d, Def: def,
						Op: op, Decision: core.Decision{Outcome: core.OutcomeAllow}, Input: in, DH: [32]byte{7}, Started: s})
				}, func() []core.ExecRequest {
					return append(append([]core.ExecRequest{}, e.up.reqs...), e.router.Requests...)
				}
		},
		"mail verbs": func(t *testing.T) (func(started) (core.RunResult, error), sent) {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			ctx := context.Background()
			def, op, err := e.cat.Resolve(ctx, principal, e.conn, "mail.message.send", 0)
			if err != nil {
				t.Fatal(err)
			}
			d, _, err := e.rt.Describe(ctx, principal, def, op, json.RawMessage(sendInput))
			if err != nil {
				t.Fatal(err)
			}
			return func(s started) (core.RunResult, error) {
				return e.rt.Run(ctx, core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{Outcome: core.OutcomeAllow},
					Def: def, Op: op, Input: json.RawMessage(sendInput), DH: [32]byte{1}, Started: s})
			}, func() []core.ExecRequest { return e.router.Requests }
		},
		"an upload by mail": func(t *testing.T) (func(started) (core.RunResult, error), sent) {
			e := newMailFilesEnv(t, grant.MailFilesProtocol)
			ctx := core.WithCall(context.Background(), "call_mail_files")
			def, op, err := e.cat.Resolve(ctx, reader, "c", "mail.message.attach.send", 0)
			if err != nil {
				t.Fatal(err)
			}
			d, _, err := e.rt.Describe(ctx, reader, def, op, json.RawMessage(attachInput))
			if err != nil {
				t.Fatal(err)
			}
			in, err := opruntime.FillStageSHA(json.RawMessage(attachInput), d.File.Staged())
			if err != nil {
				t.Fatal(err)
			}
			return func(s started) (core.RunResult, error) {
				return e.rt.Run(ctx, core.RunRequest{Call: "call_mail_files", Descriptor: d, Def: def, Op: op,
					Decision: core.Decision{Outcome: core.OutcomeAllow}, Input: in, DH: [32]byte{7}, Started: s})
			}, func() []core.ExecRequest { return e.up.reqs }
		},
	} {
		t.Run(name, func(t *testing.T) {
			run, out := start(t)
			var recorded [][]byte
			res, err := run(func(_ context.Context, brk core.BrokerID, gid []byte) error {
				recorded = append(recorded, gid)
				if len(out()) >= len(recorded) || brk == "" {
					t.Errorf("request %d was sent before it was recorded (broker %q)", len(recorded), brk)
				}
				return nil
			})
			if err != nil || len(recorded) < 2 || len(res.Grants) != len(recorded) {
				t.Fatalf("recorded %d requests, the entry names %d: %v", len(recorded), len(res.Grants), err)
			}
			for i, g := range res.Grants {
				if !bytes.Equal(g, recorded[i]) {
					t.Errorf("grant %d is not the recorded one", i)
				}
			}

			run, out = start(t)
			res, err = run(func(context.Context, core.BrokerID, []byte) error { return errors.New("no database") })
			if kelso.CodeOf(err) != problem.Transient || !res.NothingSent || len(res.Grants) != 0 || len(out()) != 0 {
				t.Errorf("no first record: %v, nothing sent %v, %d requests", err, res.NothingSent, len(out()))
			}

			run, out = start(t)
			n := 0
			res, err = run(func(context.Context, core.BrokerID, []byte) error {
				if n++; n > 1 {
					return errors.New("no database")
				}
				return nil
			})
			if n < 2 || len(out()) != 1 || len(res.Grants) != 1 || res.NothingSent {
				t.Errorf("no second record: %d tried, %d sent, %d grants, nothing sent %v", n, len(out()), len(res.Grants), res.NothingSent)
			}
			var ke *kelso.Error
			if err != nil && (!errors.As(err, &ke) || ke.Code != problem.UnknownOutcome || ke.RetryAfter != 0) {
				t.Errorf("no second record: %v, want unknown_outcome without a wait, or the op's own success", err)
			}
		})
	}
}

// A database that doesn't answer when a grant is counted keeps an approved call for some seconds, not for ever: nobody waits
// for such a call who could end it. Nothing is sent, and what went before stays known.
func TestAGrantIsCountedInLimitedTime(t *testing.T) {
	for silent, sent := range map[int]int{1: 0, 2: 1} {
		synctest.Test(t, func(t *testing.T) {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			e.approvals.silent = silent
			ctx := context.Background()
			def, op, err := e.cat.Resolve(ctx, principal, e.conn, "mail.message.send", 0)
			if err != nil {
				t.Fatal(err)
			}
			d, _, err := e.rt.Describe(ctx, principal, def, op, json.RawMessage(sendInput))
			if err != nil {
				t.Fatal(err)
			}
			begun := time.Now()
			res, err := e.rt.Run(ctx, core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{Outcome: core.OutcomeAsk},
				Approval: "apr_1", Def: def, Op: op, Input: json.RawMessage(sendInput), DH: [32]byte{1}})
			if took := time.Since(begun); took > 10*time.Second {
				t.Errorf("request %d: the call took %s", silent, took)
			}
			if len(e.router.Requests) != sent || len(res.Grants) != sent {
				t.Errorf("request %d: %d sent, %d grants", silent, len(e.router.Requests), len(res.Grants))
			}
			if sent == 0 && (kelso.CodeOf(err) != problem.Transient || !res.NothingSent) || sent > 0 && err != nil && kelso.CodeOf(err) != problem.UnknownOutcome {
				t.Errorf("request %d: %v, nothing sent %v", silent, err, res.NothingSent)
			}
		})
	}
}
