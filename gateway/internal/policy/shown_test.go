package policy

import (
	"context"
	"strconv"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

// What a verified step-up showed (its loosening lines) is compared, under the change's own lock, with what the change
// derives when it applies: an owner's entry, and an activation without If-Match (whose active version may move between
// the step-up and the apply). A change that derives other lines is refused with conflict and applies nothing; the same
// lines apply.
func TestAppliedOnlyAsShown(t *testing.T) {
	e := newPersonalEnv(t, nil)
	wide := []byte(`{"shortcut": "full-access"}`)
	shownAs := func(lines []string) (context.Context, func(context.Context) (context.Context, error)) {
		ctx, _ := core.WithStepUpShown(context.Background())
		return ctx, func(ctx context.Context) (context.Context, error) {
			core.VerifiedStepUpShown(ctx, lines)
			return core.WithStepUp(ctx), nil
		}
	}
	other := []string{LooseningHeading, "- something the step-up showed"}
	ctx, stepUp := shownAs(other)
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, wide, "", stepUp); code(err) != problem.Conflict {
		t.Fatalf("an entry other than shown: %v", err)
	}
	if v, _ := e.s.PersonalPolicy(context.Background(), e.bobP(), e.mine); v.Version != 0 {
		t.Fatalf("applied: %+v", v)
	}
	shown, err := e.s.PersonalStepUpDetails(context.Background(), e.bobP(), e.mine, wide, "")
	if err != nil || len(shown) == 0 {
		t.Fatalf("details %q %v", shown, err)
	}
	ctx, stepUp = shownAs(shown)
	if _, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), e.mine, wide, "", stepUp); err != nil {
		t.Fatalf("as shown: %v", err)
	}

	// An activation without If-Match: the lines it derives against the version active when it applies.
	var keep string
	for _, c := range personalWideningCases {
		if !c.widens {
			keep = c.next
			break
		}
	}
	v, err := e.s.Create(context.Background(), e.ta, e.admin, "version: 1\n"+keep)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stepUp = shownAs(other)
	ctx, _ = stepUp(ctx)
	if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); code(err) != problem.Conflict {
		t.Fatalf("an activation other than shown: %v", err)
	}
	if a, _ := e.s.Active(context.Background(), e.ta); a.Version == v.Version {
		t.Fatal("activated")
	}
	lines, err := e.s.ActivationStepUpDetails(context.Background(), e.ta, strconv.Itoa(v.Version), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stepUp = shownAs(lines)
	ctx, _ = stepUp(ctx)
	if _, err := e.s.Activate(ctx, e.ta, v.Version, e.admin, "", true); err != nil {
		t.Fatalf("as shown: %v", err)
	}
	// Without a verified step-up in ctx (a change set's item, a test of the store) nothing is compared.
	if err := core.ShownMatches(context.Background(), other); err != nil {
		t.Fatal(err)
	}
}
