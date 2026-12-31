package pipeline

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// The caller may read their own entry, so it must not name a place that their answer kept from them.
func TestEntryKeepsThePlaceTheCallerIsNotTold(t *testing.T) {
	e := &kelso.Error{Code: problem.PolicyDenied, Rule: "bots-never-write", Detail: "bots-never-write", Layer: kelso.LayerWorkspace}
	if l := refusalField(e, StepDecide)["layer"]; l != "workspace" {
		t.Errorf("told to the caller, and the entry says %v", l)
	}
	e.Detail = ""
	if l, ok := refusalField(e, StepDecide)["layer"]; ok {
		t.Errorf("kept from the caller, and the entry says %v", l)
	}
}
