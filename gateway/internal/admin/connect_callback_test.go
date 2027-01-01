package admin_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// The public callback may land on the home workspace or on a process that never saw the begin answer.
func TestOAuthCallbackLocatesThePoolWorkspace(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	begun, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	state := strings.TrimPrefix(begun.(gen.BeginConnectionOAuth200JSONResponse).AuthorizeUrl, "https://auth.fakes.test/authorize?state=")
	cfg := w.cfg
	cfg.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	cfg.OAuthWorkspace = func(_ context.Context, brk core.BrokerID) (core.WorkspaceID, error) {
		if brk == w.broker.brk {
			return w.wsp, nil
		}
		return cfg.Workspace, nil
	}
	receiving, err := admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !receiving.OAuthStateBegun(w.ctx, state) {
		t.Fatal("another workspace's gateway did not find the begun state")
	}
	code := canary.New("callback-code")
	out, err := receiving.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: &code}})
	if err != nil {
		t.Fatal(err)
	}
	location := out.(gen.OauthCallback303Response).Headers.Location
	if location == nil || !strings.Contains(*location, "result=connected") {
		t.Fatal("the public callback did not finish in the pool workspace")
	}
	// A locator is not a state check: changing just the secret must still fail closed.
	_, err = receiving.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state + "changed", Code: &code}})
	if kelso.CodeOf(err) != problem.OAuthStateUnknown {
		t.Fatalf("unknown state: %s", kelso.CodeOf(err))
	}
}

// A known connection cannot route a staged callback to the ordinary OAuth completion that activates immediately.
func TestOAuthCallbackDoesNotCompleteAStagedAttempt(t *testing.T) {
	w := newPortWorld(t)
	state := string(w.binding.Broker) + "." + string(w.binding.Connection) + ".unrecognized"
	code := canary.New("staged-callback")
	_, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: &code}})
	if kelso.CodeOf(err) != problem.OAuthStateUnknown {
		t.Fatalf("staged callback: %s", kelso.CodeOf(err))
	}
	if len(w.broker.actions) != 0 {
		t.Fatal("staged callback reached ordinary OAuth completion")
	}
}

// A flow begun on the broker host has no gateway sign-in reservation until its public callback arrives.
func TestBrokerHostCallbackReservesItsSignIn(t *testing.T) {
	for _, noPlace := range []bool{false, true} {
		t.Run(fmt.Sprint("no place ", noPlace), func(t *testing.T) {
			w := newWorld(t)
			con := w.create("work", gen.ShortcutReadOnly, nil).Id
			state := string(w.broker.brk) + "." + con + "." + base64.RawURLEncoding.EncodeToString([]byte(canary.New("host-state")))
			w.broker.states[state] = con
			if noPlace {
				w.broker.noPlace = kelso.New(problem.Conflict, "no place is left")
			}
			code := canary.New("host-callback")
			out, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: &code}})
			if noPlace {
				if kelso.CodeOf(err) != problem.OAuthStateUnknown {
					t.Fatalf("callback without a place: %s", kelso.CodeOf(err))
				}
				if len(w.broker.grants) != 0 {
					t.Fatal("a callback without a reservation reached the broker")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			location := out.(gen.OauthCallback303Response).Headers.Location
			if location == nil || !strings.Contains(*location, "result=connected") {
				t.Fatal("the broker-host callback did not connect")
			}
			want := []string{fmt.Sprintf("begins %s default, sent 0", con), fmt.Sprintf("numbered %s default 1 of 1, sent 1", con)}
			if !slices.Equal(w.broker.signIns, want) {
				t.Fatalf("sign-in bookkeeping: %q, want %q", w.broker.signIns, want)
			}
		})
	}
}
