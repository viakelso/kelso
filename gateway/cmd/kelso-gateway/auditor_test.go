package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// Somebody who is only an auditor reads the shared connections that the log is about, with the scopes their real sign-in has.
// They get no catalog of operations with that and can't call one, also on a connection that is open to everybody.
func TestAnAuditorsSignInReadsConnectionsOnly(t *testing.T) {
	home, _, _ := newSides(t)
	fix, wsp := team.New(t, home.db), string(home.cfg.Workspace)
	auditor := *home
	auditor.account = fix.Account("audrey")
	fix.Member(wsp, auditor.account, "audrey", "auditor")
	open, payroll := storetest.AddConnection(t, home.db, wsp, "open", ""), storetest.AddConnection(t, home.db, wsp, "payroll", "")
	storetest.AddConnectionMember(t, home.db, wsp, payroll, string(home.ownerID), "")
	diary := storetest.AddConnection(t, home.db, wsp, "diary", string(home.ownerID))
	cookie := auditor.cookie()
	ask := func(method, path, body string) answer {
		r := httptest.NewRequest(method, gwOrigin+path, strings.NewReader(body))
		browser(r)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Cookie", cookie)
		return home.serve(r)
	}
	a := ask(http.MethodGet, "/v1/connections", "")
	var list struct {
		Items []struct {
			ID       string `json:"id"`
			NoAccess bool   `json:"no_access"`
		} `json:"items"`
	}
	if err := json.Unmarshal(a.body, &list); err != nil || a.code != http.StatusOK {
		t.Fatalf("list: %d %s", a.code, a.body)
	}
	got := map[string]bool{}
	for _, c := range list.Items {
		got[c.ID] = c.NoAccess
	}
	if noAccess, listed := got[payroll]; len(got) != 2 || !listed || !noAccess || got[open] {
		t.Errorf("list: %s", a.body)
	}
	for path, want := range map[string]int{"/v1/connections/" + payroll: http.StatusOK, "/v1/connections/" + diary: http.StatusNotFound,
		"/v1/catalog": http.StatusForbidden, "/v1/catalog/connectors": http.StatusForbidden} {
		if a := ask(http.MethodGet, path, ""); a.code != want {
			t.Errorf("%s: %d %s, want %d", path, a.code, a.body, want)
		}
	}
	if a := ask(http.MethodPost, "/v1/connections/"+open+"/ops/github.repo.get", `{"owner":"a","repo":"b"}`); a.code != http.StatusForbidden || a.problem() != "insufficient_scope" {
		t.Errorf("a call: %d %s", a.code, a.body)
	}
}
