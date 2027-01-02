package core_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

func TestTheApprovalPageIsForPeopleWhoDecideInKelso(t *testing.T) {
	if got := core.ApprovalPage("https://gw.test/", core.Principal{}, "apr_x"); got != "https://gw.test/approve/apr_x" {
		t.Error(got)
	}
	if got := core.ApprovalPage("https://gw.test", core.Principal{Ceiling: &core.AppCeiling{}}, "apr_x"); got != "" {
		t.Error("the people of a managed workspace are sent to kelso's page", got)
	}
}
