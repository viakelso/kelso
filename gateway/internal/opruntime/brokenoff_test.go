package opruntime_test

import (
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/mailwire"
)

// An upload op that kelso stops before its second request has left the file at the service: the run says so
// (BrokenOff). When the upload itself is what failed, nothing was done and the error stays definite.
func TestUploadBrokenOff(t *testing.T) {
	noBroker := func(core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "")
	}
	for name, tc := range map[string]struct {
		set  func(*upEnv)
		want bool
		code problem.Code
	}{
		"no broker for the note": {func(e *upEnv) { e.router.Func = noBroker }, true, problem.BrokerUnavailable},
		"after an unconfirmed upload": {func(e *upEnv) { e.up.status, e.up.answer = 503, `{}` }, false,
			problem.UnknownOutcome},
		"the service refuses the note":   {func(e *upEnv) { e.router.Func = answer(422, nil, `{}`) }, false, problem.InvalidInput},
		"the service refuses the upload": {func(e *upEnv) { e.up.status, e.up.answer = 403, `{}` }, false, problem.SourceForbidden},
		"the staged bytes changed":       {func(e *upEnv) { e.stages.changed = true }, false, problem.FileChanged},
	} {
		t.Run(name, func(t *testing.T) {
			e := newUpEnv(t)
			tc.set(e)
			def, op, d, in, err := e.describe(t, upInput)
			if err != nil {
				t.Fatal(err)
			}
			res, err := e.run(t, in, def, op, d, "")
			if kelso.CodeOf(err) != tc.code || res.BrokenOff != tc.want {
				t.Fatalf("%v, broken off %v; want %s, %v", err, res.BrokenOff, tc.code, tc.want)
			}
		})
	}
}

// A mail write that kelso stops after a verb that only reads (the search for the trash folder) changed nothing. A
// submission the server answered with a result kelso can't read may have been sent.
func TestMailBrokenOff(t *testing.T) {
	e := newMailEnv(t, mailc.Connector(), mailServer(250))
	e.notSent = map[string]error{mailwire.VerbMove: kelso.New(problem.BrokerUnavailable, "")}
	res, err := e.runApproved(t, "mail.message.trash", `{"id":"INBOX/9/4"}`)
	if kelso.CodeOf(err) != problem.BrokerUnavailable || res.BrokenOff {
		t.Fatalf("trash: %v, broken off %v", err, res.BrokenOff)
	}

	e = newMailEnv(t, mailc.Connector(), mailServer(250))
	answer := e.router.Func
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		r, err := answer(req)
		if req.Exec.GetMail().GetVerb() == mailwire.VerbSubmit {
			r.Body = []byte("no json")
			r.Result.Mail.BodySize = uint64(len(r.Body))
		}
		return r, err
	}
	if res, err = e.runApproved(t, "mail.message.send", sendInput); err == nil || !res.BrokenOff {
		t.Fatalf("send: %v, broken off %v", err, res.BrokenOff)
	}
}

// A wait says that the same call may be sent again. Once an earlier request of a write was answered it may not: a client
// that only reads the wait would upload the file twice. When the only request was refused, the wait stays.
func TestNoWaitAfterAnAnsweredWrite(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*upEnv)
		wait bool
	}{
		"the note is rate limited":   {func(e *upEnv) { e.router.Func = answer(429, map[string]string{"Retry-After": "30"}, `{}`) }, false},
		"the upload is rate limited": {func(e *upEnv) { e.up.status, e.up.answer = 429, `{}` }, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newUpEnv(t)
			tc.set(e)
			def, op, d, in, err := e.describe(t, upInput)
			if err != nil {
				t.Fatal(err)
			}
			_, err = e.run(t, in, def, op, d, "")
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != problem.RateLimited || (ke.RetryAfter > 0) != tc.wait {
				t.Fatalf("%+v, want rate_limited with a wait: %v", err, tc.wait)
			}
		})
	}
}
