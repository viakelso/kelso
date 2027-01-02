package main

import (
	"context"
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/proto"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// An empty store reports offers immediately and follows host app/list changes through its existing consent report.
func TestPoolStoreReportsSignInOffersBeforeAnyConnection(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	workspace := h.want(t, f)
	a := h.inUse(workspace)
	managing := a.st.ManagingApp()
	if _, err := h.pool.reg.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managing}}}, 0); err != nil {
		t.Fatal(err)
	}
	var previous uint64
	read := func(want string) {
		t.Helper()
		r, err := a.state.Report()
		if err != nil {
			t.Fatal(err)
		}
		if r.Consents == nil || r.Consents.SignIns == nil {
			t.Fatal("store did not report known offers")
		}
		if r.Consents.Number <= previous {
			t.Fatal("offer reports did not advance their existing sequence")
		}
		previous = r.Consents.Number
		found := false
		for _, offer := range r.Consents.SignIns.Offers {
			if offer.Connector != "github" {
				continue
			}
			found = true
			if want == "" {
				if offer.App != "" || offer.Reason != "no_oauth_app" {
					t.Fatalf("no app: %s", offer)
				}
			} else if offer.App != want || offer.Reason != "" {
				t.Fatalf("want %s: %s", want, offer)
			}
		}
		if !found {
			t.Fatal("no GitHub authorizations")
		}
		raw, _ := proto.Marshal(r)
		canary.AssertAbsent(t, "state report", raw)
	}
	call := func(run func(context.Context, *poolHost, json.RawMessage) (any, error), args oauthAppArgs) {
		t.Helper()
		raw, err := json.Marshal(args) //nolint:gosec // G117: canaries go only to the local pool control handler in this test.
		if err != nil {
			t.Fatal(err)
		}
		if _, err = run(context.Background(), h.pool, raw); err != nil {
			t.Fatal(err)
		}
	}
	read("")
	args := oauthAppArgs{Connector: "github", ClientID: "not-exported-client", Secret: []byte(canary.ClientSecret("reported-app"))}
	call(poolOAuthAppSet, args)
	read("")
	args.Secret = nil
	args.ManagingApp = managing
	args.Allow = true
	call(poolOAuthAppAllow, args)
	read("shared")
	args.Allow = false
	call(poolOAuthAppAllow, args)
	read("")
	args.Owner = managing
	args.ClientID = "own-not-exported"
	args.Secret = []byte(canary.ClientSecret("reported-own"))
	call(poolOAuthAppSet, args)
	read("product")
	if _, err := h.pool.reg.SetHostList(brokerlocal.HostList{}, 1); err != nil {
		t.Fatal(err)
	}
	read("")
}

// A connected gateway hears at once that the host stated its app to be marked for AI agents, or took that back: until then it
// refuses, or offers, by the old word.
func TestPoolTellsTheGatewayOfTheStatementAtOnce(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	workspace := h.want(t, f)
	managing := h.inUse(workspace).st.ManagingApp()
	if _, err := h.pool.reg.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managing}}}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.reg.Apps(h.pool.kr).SetSecret(t.Context(), "google", "google-client", managing, []string{"https://oauth2.googleapis.com"}, []byte(canary.ClientSecret("stated-app"))); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		command string
		want    bool
	}{{"for-agents", true}, {"not-for-agents", false}} {
		h.ok("pool", "oauth-app", c.command, "google", "--client-id", "google-client")
		eventually(t, "the gateway hears of "+c.command, func() bool {
			for _, o := range f.SignIns(workspace).GetOffers() {
				if o.GetConnector() == "google" {
					return o.GetApp() == "product" && o.GetForAgents() == c.want
				}
			}
			return false
		})
	}
}
