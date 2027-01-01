package state_test

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
)

func TestSignInOffersDistinguishUnknownFromKnownEmptyInManagedStores(t *testing.T) {
	for _, managed := range []bool{false, true} {
		app := ""
		if managed {
			app = "app_manager"
		}
		broken := false
		e, _ := newPoolEnv(t, app, func(c *state.Config) {
			c.SignIns = func() (*brokerv1.SignInOffers, error) {
				if broken {
					return nil, errors.New("app registry unavailable")
				}
				return &brokerv1.SignInOffers{}, nil
			}
		})
		report := e.st.ConsentReport(context.Background())
		if report == nil || (report.SignIns != nil) != managed {
			t.Fatalf("managed=%v: %s", managed, report)
		}
		raw, err := proto.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		var decoded brokerv1.ConsentReport
		if err := proto.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		if (decoded.SignIns != nil) != managed {
			t.Fatal("wire encoding lost known-empty presence")
		}
		broken = true
		unknown := e.st.ConsentReport(context.Background())
		if unknown == nil || unknown.SignIns != nil || unknown.Number <= report.Number {
			t.Fatal("unreadable registry gave a known snapshot or lost report ordering")
		}
	}
}
