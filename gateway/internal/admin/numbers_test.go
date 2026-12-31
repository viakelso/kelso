package admin_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/pkg/grant"
)

// One person can't use up the numbers a broker has for all, with several sessions or agents either. Somebody who enters the
// credentials of hundreds of connections one after another doesn't notice.
func TestNumbersPerPerson(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	as := func(chain ...core.PrincipalID) context.Context {
		return core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: chain[len(chain)-1], Kind: ids.KindUser, Roles: []string{"admin"},
			Scopes: roleScopes("admin"), Chain: core.Chain{IDs: chain}})
	}
	target := func(ctx context.Context) error {
		_, err := w.admin.GetSealTarget(ctx, gen.GetSealTargetRequestObject{Connection: "work"})
		return err
	}
	one, other := core.PrincipalID(ids.New(ids.PrefixUser)), core.PrincipalID(ids.New(ids.PrefixUser))
	for range 300 { // connections, each with a number before and after the typing
		for range 2 {
			if err := target(as(one)); err != nil {
				t.Fatal(err)
			}
		}
	}
	w.clock.Advance(time.Minute)
	given := 600
	for ; given < 5000 && target(as(one)) == nil; given++ {
	}
	if given != 1024 {
		t.Errorf("one person got %d numbers", given)
	}
	asked := len(w.broker.numbered)
	var ke *kelso.Error
	if err := target(as(one, core.PrincipalID(ids.New(ids.PrefixAgent)))); !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter != 9*time.Minute {
		t.Errorf("the same person through an agent: %v", err)
	}
	if len(w.broker.numbered) != asked {
		t.Error("the broker was asked beyond the share")
	}
	if err := target(as(other)); err != nil {
		t.Errorf("another person: %v", err)
	}
	w.clock.Advance(9 * time.Minute)
	if err := target(as(one)); err != nil {
		t.Errorf("after ten minutes: %v", err)
	}

	w.broker.noNumber = grant.RefusalRateLimited
	if err := target(as(other)); !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter <= 0 {
		t.Errorf("a broker that has given out all it keeps: %v", err)
	}
}
