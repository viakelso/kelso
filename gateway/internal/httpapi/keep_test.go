package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// keeper records what is asked of the accesses of a person.
type keeper struct {
	core.DeviceAdmin
	asked []core.Keep
	ends  map[string]core.AccessEnd
}

func (k *keeper) KeepAccess(_ context.Context, _ core.Principal, holder string, how core.Keep) (core.AccessEnd, error) {
	k.asked = append(k.asked, how)
	return k.ends[holder], nil
}

func (k *keeper) AccessEnds(context.Context, ids.WorkspaceID, core.UserID) (map[string]core.AccessEnd, error) {
	return k.ends, nil
}

// Keeping an access until its person ends it widens it, so it takes a step-up; one more time without use and the way back
// take none. The list of apps says when each access ends, also to a device's ordinary token, which may read that list.
func TestKeepAccessRoutes(t *testing.T) {
	at := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	k := &keeper{}
	w, reg := appsWorld(t, func(c *httpapi.Config) { c.Devices = k })
	a, err := reg.Register(t.Context(), w.principal(core.ScopeAdminApps), core.AppRegistration{Name: "Board", Automation: core.AutomationInteractive}, nil)
	if err != nil {
		t.Fatal(err)
	}
	app := string(a.App)
	k.ends = map[string]core.AccessEnd{app: {At: &at, UnlessUsed: true, Soon: true}}
	path := "/v1/me/accesses/" + app
	user := w.principal(core.ScopeOpsRead)

	if r := w.send(user, http.MethodPut, path+"/until_ended", nil); r.code != http.StatusUnauthorized ||
		r.problem()["code"] != string(problem.StepUpRequired) || len(k.asked) != 0 {
		t.Fatalf("without a step-up: %d %s, asked %v", r.code, r.body, k.asked)
	}
	for _, c := range []struct {
		method, path string
		headers      []string
	}{
		{http.MethodPost, "/keep", nil},
		{http.MethodPut, "/until_ended", []string{"Kelso-Step-Up", stepUpHeader()}},
		{http.MethodDelete, "/until_ended", nil},
	} {
		r := w.send(user, c.method, path+c.path, nil, c.headers...)
		var got struct {
			EndsAt     *time.Time `json:"ends_at"`
			UnlessUsed bool       `json:"unless_used"`
			Soon       bool       `json:"soon"`
		}
		if err := json.Unmarshal(r.body, &got); r.code != http.StatusOK || err != nil || got.EndsAt == nil || !got.EndsAt.Equal(at) ||
			!got.UnlessUsed || !got.Soon {
			t.Fatalf("%s %s: %d %s", c.method, c.path, r.code, r.body)
		}
	}
	if want := []core.Keep{core.KeepNow, core.KeepUntilEnded, core.KeepByDefault}; !slices.Equal(k.asked, want) {
		t.Fatalf("asked %v, want %v", k.asked, want)
	}

	if err := reg.Consent(t.Context(), nil, w.wsp, core.UserID(w.user), core.AppID(app), core.ConsentChoice{Scopes: []string{"ops:read"},
		Connections: []core.ConnectionID{"con_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}); err != nil {
		t.Fatal(err)
	}
	r := w.send(user, http.MethodGet, "/v1/me/apps", nil)
	var mine struct {
		Items []struct {
			Access *struct {
				Soon bool `json:"soon"`
			} `json:"access"`
		} `json:"items"`
	}
	if err := json.Unmarshal(r.body, &mine); r.code != http.StatusOK || err != nil || len(mine.Items) != 1 ||
		mine.Items[0].Access == nil || !mine.Items[0].Access.Soon {
		t.Fatalf("my apps: %d %s", r.code, r.body)
	}
}
