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
