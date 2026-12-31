package core

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// StepUpShown is what a verified step-up showed beyond its summary that only the gateway's state derives (the
// lines of authn.Config.StepUpDetails: a loosening's reasons), as the gateway worked them out again when the step-up
// was used. The verifier fills it (Verified); a change applied under its own lock compares what it now derives with it
// (ShownMatches), so a change that moved between the step-up's use and the apply isn't applied unseen.
type StepUpShown struct {
	verified bool
	lines    []string
}

type stepUpShownKey struct{}

// WithStepUpShown returns ctx holding a StepUpShown for a verifier to fill, and it; ctx's own when it has one.
func WithStepUpShown(ctx context.Context) (context.Context, *StepUpShown) {
	if s := stepUpShownOf(ctx); s != nil {
		return ctx, s
	}
	s := &StepUpShown{}
	return context.WithValue(ctx, stepUpShownKey{}, s), s
}

func stepUpShownOf(ctx context.Context) *StepUpShown {
	s, _ := ctx.Value(stepUpShownKey{}).(*StepUpShown)
	return s
}

// VerifiedStepUpShown records the lines a step-up verified in ctx showed (none when ctx holds no StepUpShown).
func VerifiedStepUpShown(ctx context.Context, lines []string) {
	if s := stepUpShownOf(ctx); s != nil {
		s.verified, s.lines = true, slices.Clone(lines)
	}
}

// ShownLines returns the lines a step-up verified in ctx showed; false when ctx holds none.
func ShownLines(ctx context.Context) ([]string, bool) {
	if s := stepUpShownOf(ctx); s != nil && s.verified {
		return slices.Clone(s.lines), true
	}
	return nil, false
}

// ShownMatches refuses (conflict) when ctx holds a verified step-up whose derived lines aren't lines, as the change
// now derives them under its lock. It fails closed: a request whose own step-up the API verified (SteppedUp) but
// whose context holds no verified statement is refused (internal), as the API didn't hand the statement on. With no
// step-up of the request's own (a change set's item or setup mode, which the gateway runs with the owner's touch;
// an approved two-person run, bound to its version) there is nothing to compare.
func ShownMatches(ctx context.Context, lines []string) error {
	s := stepUpShownOf(ctx)
	switch {
	case s != nil && s.verified:
		if !slices.Equal(s.lines, lines) {
			return kelso.New(problem.Conflict, "what the step-up showed has changed since it was confirmed; confirm again")
		}
		return nil
	case SteppedUp(ctx):
		return kelso.New(problem.Internal, "the step-up's statement isn't in the request's context")
	}
	return nil
}
