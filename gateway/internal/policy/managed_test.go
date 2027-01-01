package policy

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// An app's choice sets the four permissions and nothing else, makes a first version when there is none, and is undone with
// the transaction it belongs to.
func TestSetCategories(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	const app core.PrincipalID = "app_board00000000000000000000"
	follow := func(context.Context, *store.Queries) error { return nil }
	four := func() CategoryPermissions {
		t.Helper()
		_, doc, err := e.s.activeState(ctx, e.ta)
		if err != nil {
			t.Fatal(err)
		}
		return documentPermissions(doc).CategoryPermissions
	}
	full := CategoryPermissions{core.OutcomeAllow, core.OutcomeAllow, core.OutcomeAllow, core.OutcomeAllow}
	if err := e.s.SetCategories(ctx, e.ta, app, full, follow); err != nil {
		t.Fatal(err)
	}
	v, err := e.s.Active(ctx, e.ta)
	if err != nil || v.Version != 1 || four() != full {
		t.Fatalf("version %d, %+v, %v", v.Version, four(), err)
	}
	_, doc, err := e.s.activeState(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	if p := documentPermissions(doc); p.HighRiskTouch != HighRiskTouchEach || p.reach("") != shortcutReach("") {
		t.Errorf("all four allowed changed how far they reach: %+v", p)
	}
	if err := e.s.SetCategories(ctx, e.ta, app, full, follow); err != nil {
		t.Fatal(err)
	}
	if again, _ := e.s.Active(ctx, e.ta); again.Version != v.Version {
		t.Errorf("the same again made version %d", again.Version)
	}
	late := errors.New("late")
	if err := e.s.SetCategories(ctx, e.ta, app, CategoryPermissions{core.OutcomeDeny, core.OutcomeDeny, core.OutcomeDeny, core.OutcomeDeny},
		func(context.Context, *store.Queries) error { return late }); !errors.Is(err, late) || four() != full {
		t.Errorf("a change whose transaction failed: %v %+v", err, four())
	}
}
