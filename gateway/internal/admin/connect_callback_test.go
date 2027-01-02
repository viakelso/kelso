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
	"viakelso.com/kelso/gateway/internal/store/storetest"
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

// Once the broker has reported the proposed connection, an ordinary completion would find all it needs, and activate the
// account without the browser's cookie and the product's word.
func TestOAuthCallbackRefusesAReportedStagedAttempt(t *testing.T) {
	w := newPortWorld(t)
	ordinary := w.create("work", gen.ShortcutReadOnly, nil).Id
	for con, staged := range map[string]bool{string(w.binding.Connection): true, ordinary: false} {
		if staged {
			if err := storetest.Exec(t, w.db, `UPDATE connections SET broker_id = $3, record = (SELECT record FROM connections WHERE workspace_id = $1 AND id = $4) WHERE workspace_id = $1 AND id = $2`,
				string(w.wsp), con, string(w.broker.brk), ordinary); err != nil {
				t.Fatal(err)
			}
			w.broker.records[con] = w.broker.records[ordinary]
		}
		state := string(w.broker.brk) + "." + con + "." + base64.RawURLEncoding.EncodeToString([]byte(canary.New("staged-state")))
		w.broker.states[state] = con
		code := canary.New("staged-callback")
		before := len(w.broker.actions)
		_, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: &code}})
		if reached := len(w.broker.actions) > before; reached == staged || (err == nil) == staged {
			t.Errorf("staged %v: reached the broker %v, %v", staged, reached, err)
		}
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

// A public state cannot reserve a slot that the manifest or the connection's record does not have.
func TestBrokerHostCallbackRejectsUndeclaredSlotsBeforeReservation(t *testing.T) {
	for _, source := range []string{"neither", "record only", "manifest only"} {
		t.Run(source, func(t *testing.T) {
			w := newWorld(t)
			con := w.create("work", gen.ShortcutReadOnly, nil).Id
			slot := "invented"
			rec := w.broker.records[con]
			switch source {
			case "record only":
				rec.Slots = append(slices.Clone(rec.Slots), slot)
			case "manifest only":
				slot = "default"
				rec.Slots = slices.DeleteFunc(slices.Clone(rec.Slots), func(s string) bool { return s == slot })
			}
			(&confirmWorld{world: w}).setRecord(con, rec)
			state := string(w.broker.brk) + "." + con + "." + slot + "~" + base64.RawURLEncoding.EncodeToString([]byte(canary.New("slot-state")))
			code := canary.New("slot-callback")
			_, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: &code}})
			if kelso.CodeOf(err) != problem.OAuthStateUnknown {
				t.Fatalf("undeclared slot: %s", kelso.CodeOf(err))
			}
			if len(w.broker.signIns) != 0 {
				t.Fatal("an undeclared slot reached sign-in bookkeeping")
			}
			if len(w.broker.grants) != 0 {
				t.Fatal("an undeclared slot reached the broker")
			}
		})
	}
}

// A service's separate MCP sign-in uses its own real slot even when the gateway never saw the begin.
func TestBrokerHostCallbackCompletesARealMCPSlot(t *testing.T) {
	w := newWorld(t)
	preset := gen.ShortcutReadOnly
	created, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{BrokerGroup: "default", Connector: "notion", Label: "notes", Shortcut: &preset}})
	if err != nil {
		t.Fatal(err)
	}
	con := gen.Connection(created.(gen.CreateConnection201JSONResponse)).Id
	state := string(w.broker.brk) + "." + con + ".mcp~" + base64.RawURLEncoding.EncodeToString([]byte(canary.New("mcp-state")))
	w.broker.states[state] = con
	code := canary.New("mcp-callback")
	out, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: &code}})
	if err != nil {
		t.Fatal(err)
	}
	location := out.(gen.OauthCallback303Response).Headers.Location
	if location == nil || !strings.Contains(*location, "result=connected") {
		t.Fatal("the MCP callback did not connect")
	}
	if len(w.broker.actions) != 1 || w.broker.actions[0].GetSlot() != "mcp" {
		t.Fatal("the callback did not complete the MCP slot")
	}
	want := []string{fmt.Sprintf("begins %s mcp, sent 0", con), fmt.Sprintf("numbered %s mcp 1 of 1, sent 1", con)}
	if !slices.Equal(w.broker.signIns, want) {
		t.Fatalf("MCP bookkeeping: %q, want %q", w.broker.signIns, want)
	}
}

// Every broker refusal settles the reservation before the anonymous callback answers.
func TestBrokerHostCallbackRefusalsSettleReservations(t *testing.T) {
	w := newWorld(t)
	con := w.create("work", gen.ShortcutReadOnly, nil).Id
	for range 16 {
		state := string(w.broker.brk) + "." + con + "." + base64.RawURLEncoding.EncodeToString([]byte(canary.New("refused-state")))
		code := canary.New("refused-callback")
		before := len(w.broker.signIns)
		_, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: &code}})
		if kelso.CodeOf(err) != problem.OAuthStateUnknown {
			t.Fatalf("refused callback: %s", kelso.CodeOf(err))
		}
		got := w.broker.signIns[before:]
		if len(got) != 2 || !strings.HasPrefix(got[0], "begins "+con+" default,") || !strings.HasPrefix(got[1], "refused "+con+" default of ") {
			t.Fatalf("a refused callback did not settle its reservation: %q", got)
		}
	}
}
