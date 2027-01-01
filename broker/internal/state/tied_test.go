package state_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A long read that the service ties to the app goes by whose app the host says it is and by what the host opened. The gateway
// decides the same from the report. Every other use of the same credential stays as it was.
func TestATiedHistoryGoesByTheApp(t *testing.T) {
	opened := []brokerlocal.OwnAppUse{{Service: "github", Use: manifest.UseHistory, RestsOn: "their answer"}}
	elsewhere := []brokerlocal.OwnAppUse{{Service: "slack", Use: manifest.UseHistory, RestsOn: "their answer"}}
	type host struct {
		name   string
		hosted bool
		opened []brokerlocal.OwnAppUse
	}
	standalone, closed := host{"standalone", false, nil}, host{"hosted", true, nil}
	other, open := host{"hosted, another service opened", true, elsewhere}, host{"hosted, opened", true, opened}
	for _, c := range []struct {
		host
		pasted bool
		owner  string // of the app in the pool's list, "-" if it isn't in it
		who    string
		want   appuse.Reason
	}{
		{standalone, true, "-", grant.ConsumerPrograms, appuse.Permitted},
		{standalone, false, "-", grant.ConsumerPrograms, appuse.Permitted},
		{standalone, false, "-", "app_1", appuse.Permitted},
		{standalone, false, "", grant.ConsumerPrograms, appuse.AppNotAuthorized},
		{closed, false, "-", grant.ConsumerPrograms, appuse.OwnAppNotEnabled},
		{closed, true, "-", grant.ConsumerKelso, appuse.OwnAppNotEnabled},
		{other, false, "-", grant.ConsumerPrograms, appuse.OwnAppNotEnabled},
		{open, false, "-", grant.ConsumerPrograms, appuse.Permitted},
		{open, false, "-", grant.ConsumerKelso, appuse.Permitted},
		{open, false, "-", "app_1", appuse.OwnAppOutsideProduct},
		{open, true, "-", grant.ConsumerPrograms, appuse.AppNotVerified},
		{open, false, "", grant.ConsumerKelso, appuse.AppNotAuthorized},
		{open, false, "app_other", grant.ConsumerPrograms, appuse.AppOfAnotherProduct},
	} {
		e := newEnv(t, func(s *state.Config) {
			s.OAuthApp = func(connector, client string) (string, bool, error) {
				if connector != "github" || client != "client" {
					t.Errorf("asked for %s, %s", connector, client)
				}
				return c.owner, c.owner != "-", nil
			}
		})
		consentEnv(t, e, c.hosted)
		if _, err := e.st.SetHostList(brokerlocal.HostList{Hosted: c.hosted, OwnApps: c.opened,
			Products: []brokerlocal.Product{{ID: "planner", Apps: []string{"app_1"}}}}); err != nil {
			t.Fatal(err)
		}
		if c.pasted {
			e.paste(tokenA)
		} else {
			e.signedIn(e.store, nil, nil, store.Workspace)
		}
		cred, err := e.store.Credential(context.Background(), conA, "default")
		if err != nil {
			t.Fatal(err)
		}
		told, _ := e.told()
		use := appuse.UseFor(manifest.OwnAppFree, nil)
		if got, err := e.st.MayUse(cred, c.who, use); err != nil || got != c.want || told.Decide(c.who, use) != c.want {
			t.Errorf("%s, pasted %v, an app of %q, for %s: %q, %v, by the report %q, want %q", c.name, c.pasted, c.owner, c.who, got, err,
				told.Decide(c.who, use), c.want)
		}
		if got, err := e.st.MayUse(cred, c.who, appuse.UseFor("", nil)); err != nil || got != appuse.Permitted {
			t.Errorf("%s, pasted %v, for %s, another use: %q, %v", c.name, c.pasted, c.who, got, err)
		}
	}
}
