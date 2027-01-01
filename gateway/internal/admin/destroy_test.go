package admin_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

// putCredential stores a credential in the default slot of a connection, with a number that it asks for first.
func (w *world) putCredential(label string) error {
	target, err := w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: label})
	if err != nil {
		return err
	}
	tg := target.(gen.GetSealTarget200JSONResponse)
	_, err = w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: label,
		Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: gen.Put, Slot: "default", Number: tg.Number,
			Sealed: base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))}})
	return err
}

func (w *world) beginOAuth(label string) (string, error) {
	res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: label})
	if err != nil {
		return "", err
	}
	return res.(gen.BeginConnectionOAuth200JSONResponse).AuthorizeUrl, nil
}

// Every sign-in has its place before the broker hears of it, and its number is stored before anybody gets its address. Without
// that a sign-in could be in a store that no order names.
func TestASignInHasItsPlaceAndNumber(t *testing.T) {
	w := newWorld(t)
	con := w.create("work", gen.ShortcutReadOnly, nil).Id
	said := func(what string, want ...string) {
		t.Helper()
		for i := range want {
			want[i] = strings.Replace(want[i], "@", con+" default", 1)
		}
		if got := w.broker.signIns; !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
		w.broker.signIns = nil
	}
	if err := w.putCredential("work"); err != nil {
		t.Fatal(err)
	}
	said("a credential", "begins @, sent 0", "numbered @ 1 of 1, sent 1")
	url, err := w.beginOAuth("work")
	if err != nil {
		t.Fatal(err)
	}
	said("a sign-in", "begins @, sent 1", "numbered @ 2 of 1, sent 2")
	state := strings.TrimPrefix(url, "https://auth.fakes.test/authorize?state=")
	if _, err := w.admin.OauthCallback(w.as(), gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: ptr("code")}}); err != nil {
		t.Fatal(err)
	}
	said("its end", "begins @, sent 2", "numbered @ 3 of 1, sent 3")

	w.broker.ordered = kelso.New(problem.Conflict, "it goes with an order")
	if url, err := w.beginOAuth("work"); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a sign-in that an order covers: %q %v", url, err)
	}
	w.broker.signIns, w.broker.ordered = nil, nil
	w.broker.beginRuns = ""
	if url, err := w.beginOAuth("work"); kelso.CodeOf(err) != problem.BrokerRefused {
		t.Errorf("a sign-in that the broker refuses: %q %v", url, err)
	}
	if got, want := w.broker.signIns, "refused "+con+" default of 1"; len(got) != 2 || got[1] != want {
		t.Errorf("a refused sign-in: %q, want %q at the end", got, want)
	}
	w.broker.noPlace = kelso.New(problem.Conflict, "no place is left")
	sent := len(w.broker.grants)
	if err := w.putCredential("work"); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a credential without a place: %v", err)
	}
	if url, err := w.beginOAuth("work"); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a sign-in without a place: %q %v", url, err)
	}
	if n := len(w.broker.grants) - sent; n != 0 {
		t.Errorf("%d grants were sent for sign-ins without a place", n)
	}
}

// ordersOf are orders for the connections, all from long ago.
func (w *world) ordersOf(cons ...string) {
	w.broker.orders = tunnelhub.StoreOrders{Broker: w.broker.brk, Epoch: 4}
	for i, con := range cons {
		w.broker.orders.Orders = append(w.broker.orders.Orders, tunnelhub.Order{Connection: con, Slot: "default", UpTo: uint64(i + 7),
			Since: w.clock.Now(), Unheard: true})
	}
}

// Each order goes to the store with a grant of its own, for that slot and number, and is logged with what came of it. One that is
// refused stays due and doesn't hold up the others.
func TestOrdersToDestroyAreSent(t *testing.T) {
	w := newWorld(t)
	a, b, c := ids.New(ids.PrefixConnection), ids.New(ids.PrefixConnection), ids.New(ids.PrefixConnection)
	w.ordersOf(a, b, c)
	w.broker.refuses = map[string]string{a: grant.RefusalLocalOnly}
	left, err := w.admin.SendOrders(w.ctx, w.wsp)
	if !left || kelso.CodeOf(err) != problem.BrokerRefused {
		t.Errorf("with one refused: left %t, %v", left, err)
	}
	var got []string
	for _, g := range w.broker.grants {
		got = append(got, fmt.Sprint(g.Con, g.Act.Op, g.Act.Slot, g.Act.Gen, g.Chain.Leaf))
	}
	by := "svc_kelsodestroyeraaaaaaaaaaaa"
	if want := []string{fmt.Sprint(a, "destroy", "default", 7, by), fmt.Sprint(b, "destroy", "default", 8, by), fmt.Sprint(c, "destroy", "default", 9, by)}; !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
	entries := w.audit.Entries()
	if len(entries) != 3 {
		t.Fatalf("logged %v", w.events())
	}
	for i, want := range []struct {
		con, status string
		upTo        uint64
	}{{a, "refused", 7}, {b, "ok", 8}, {c, "ok", 9}} {
		e := entries[i]
		if e.Event != "connection.credential_destroy" || e.Workspace != w.wsp || e.Fields["connection"] != want.con || e.Fields["up_to"] != want.upTo ||
			e.Fields["actor"] != by || e.Fields["grant"] == nil || e.Fields["result"].(map[string]any)["status"] != want.status ||
			(e.Fields["receipt"] != nil) != (want.status == "ok") {
			t.Errorf("entry %d: %s %v, want %v", i, e.Event, e.Fields, want)
		}
	}

	w.broker.refuses, w.broker.grants = nil, nil
	if left, err := w.admin.SendOrders(w.ctx, w.wsp); left || err != nil || len(w.broker.grants) != 1 {
		t.Errorf("again: left %t, %v, %d grants, want the one that was refused", left, err, len(w.broker.grants))
	}
}

// Nothing is sent to a store that hasn't caught up at the pool's present connection, and one that is away is no failure. When the
// pool connects again while an order is carried out, the order stays due: the store may be another state of itself.
func TestOrdersWaitForTheirStore(t *testing.T) {
	var log bytes.Buffer
	w := newWorldWith(t, func(c *admin.Config) { c.Log = slog.New(slog.NewTextHandler(&log, nil)) })
	w.ordersOf(ids.New(ids.PrefixConnection), ids.New(ids.PrefixConnection))
	waits := func(what string, grants int) {
		t.Helper()
		before := len(w.broker.grants)
		if left, err := w.admin.SendOrders(w.ctx, w.wsp); !left || err != nil || len(w.broker.grants)-before != grants {
			t.Errorf("%s: left %t, %v, %d grants, want %d", what, left, err, len(w.broker.grants)-before, grants)
		}
	}
	w.broker.orders.Epoch = 0
	waits("not caught up", 0)
	w.broker.orders.Epoch, w.broker.online = 4, false
	waits("away", 0)
	if n := len(w.events()); n != 0 {
		t.Errorf("logged %v, and nothing was sent", w.events())
	}
	if strings.Contains(log.String(), "WARN") {
		t.Errorf("a new order is late already:\n%s", log.String())
	}
	w.clock.Advance(time.Hour)
	waits("still away an hour later", 0)
	if n := strings.Count(log.String(), "level=WARN"); n != 1 || !strings.Contains(log.String(), "orders=2") {
		t.Errorf("want one warning that two orders are late:\n%s", log.String())
	}
	w.broker.online = true
	w.broker.answered = func() {
		w.broker.mu.Lock()
		defer w.broker.mu.Unlock()
		w.broker.orders.Epoch = 5
	}
	waits("the pool connects again meanwhile", 2)
	w.broker.answered = nil
	if left, err := w.admin.SendOrders(w.ctx, core.WorkspaceID(w.wsp)); left || err != nil {
		t.Errorf("at the new connection: left %t, %v", left, err)
	}
}
