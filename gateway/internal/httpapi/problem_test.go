package httpapi

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// A poll budget refusal carries the tightest cap that would fit (fit_cap_s); other codes never do.
func TestProblemFitCap(t *testing.T) {
	p := problemOf(&kelso.Error{Code: problem.LimitExceeded, Detail: problem.LimitPollBudgetShared, FitCapS: 71})
	if p.FitCapS == nil || *p.FitCapS != 71 || p.Detail == nil || *p.Detail != problem.LimitPollBudgetShared {
		t.Fatalf("problem = %+v", p)
	}
	if p := problemOf(&kelso.Error{Code: problem.LimitExceeded, Detail: problem.LimitPollBudget}); p.FitCapS != nil {
		t.Fatalf("no cap fits, yet fit_cap_s = %d", *p.FitCapS)
	}
	if p := problemOf(&kelso.Error{Code: problem.InvalidInput, FitCapS: 71}); p.FitCapS != nil {
		t.Fatalf("invalid_input with fit_cap_s %d", *p.FitCapS)
	}
}

// A refusal at a limit a workspace setting holds names the setting and its value; other codes never do.
func TestProblemLimitSetting(t *testing.T) {
	p := problemOf(&kelso.Error{Code: problem.LimitExceeded, Detail: problem.LimitWatches, Setting: "watches_per_principal", Limit: 500})
	if p.Setting == nil || *p.Setting != "watches_per_principal" || p.Limit == nil || *p.Limit != 500 ||
		p.Detail == nil || *p.Detail != problem.LimitWatches {
		t.Fatalf("problem = %+v", p)
	}
	if p := problemOf(&kelso.Error{Code: problem.LimitExceeded, Detail: problem.LimitStreams}); p.Setting != nil || p.Limit != nil {
		t.Fatalf("a gateway limit with a setting: %+v", p)
	}
	if p := problemOf(&kelso.Error{Code: problem.TooManyPending, Detail: "20", Setting: "pending_approvals_per_principal", Limit: 20}); p.Setting == nil ||
		*p.Setting != "pending_approvals_per_principal" || p.Limit == nil || *p.Limit != 20 {
		t.Fatalf("too_many_pending without its setting: %+v", p)
	}
	if p := problemOf(&kelso.Error{Code: problem.InvalidInput, Setting: "watches_per_principal", Limit: 1}); p.Setting != nil || p.Limit != nil {
		t.Fatalf("invalid_input with a setting: %+v", p)
	}
}

// The account refusals carry their choices; other codes never do.
func TestProblemChoices(t *testing.T) {
	cs := []kelso.Choice{
		{Ref: "github@github-work", ID: "con_a", Label: "github-work", Identity: "octo-work"},
		{Ref: "github@con_b", ID: "con_b"},
	}
	for _, c := range []problem.Code{problem.AccountAmbiguous, problem.AccountUnknown, problem.OutsideFocus} {
		p := problemOf(&kelso.Error{Code: c, Choices: cs})
		if p.Choices == nil || len(*p.Choices) != 2 || (*p.Choices)[0].Ref != "github@github-work" ||
			*(*p.Choices)[0].Identity != "octo-work" || (*p.Choices)[1].Label != nil {
			t.Fatalf("%s: choices = %+v", c, p.Choices)
		}
	}
	if p := problemOf(&kelso.Error{Code: problem.NotFound, Choices: cs}); p.Choices != nil {
		t.Fatalf("not_found with choices %+v", *p.Choices)
	}
}

// The caller of a refused request is told that the limit is their own only where it is.
func TestProblemSaysWhetherTheCallerSetTheLimit(t *testing.T) {
	for _, caller := range []bool{true, false} {
		by := problemOf(&kelso.Error{Code: problem.PolicyDenied, Rule: "r1", Detail: "r1", Layer: kelso.LayerConnection, Caller: caller}).DecidedBy
		if by == nil || (by.Caller != nil) != caller || caller && !*by.Caller {
			t.Errorf("caller %v: %+v", caller, by)
		}
	}
}
