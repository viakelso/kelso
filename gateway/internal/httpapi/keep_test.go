package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// keeper records what is asked of the accesses of a person.
type keeper struct {
	core.DeviceAdmin
	asked []core.Keep
	ends  map[string]core.AccessEnd
	ended []core.EndedAccess
	seen  []string
	about []core.AskedAbout
	own   *core.AccessEnd
	fail  error
}

func (k *keeper) KeepAccess(_ context.Context, _ core.Principal, holder string, how core.Keep) (core.AccessEnd, error) {
	k.asked = append(k.asked, how)
	return k.ends[holder], nil
}

func (k *keeper) AccessEnds(context.Context, ids.WorkspaceID, core.UserID) (map[string]core.AccessEnd, error) {
	return k.ends, nil
}

func (k *keeper) OwnAccess(context.Context, core.Principal) (*core.AccessEnd, error) {
	return k.own, k.fail
}

func (k *keeper) Ended(context.Context, core.Principal) ([]core.EndedAccess, error) {
	return k.ended, k.fail
}

func (k *keeper) AskedAbout(context.Context, core.Principal) ([]core.AskedAbout, error) {
	return k.about, k.fail
}

func (k *keeper) EndSeen(_ context.Context, _ core.Principal, holder string) error {
	k.seen = append(k.seen, holder)
	return nil
}

func (k *keeper) EndingSoon(_ context.Context, p core.Principal) (out []core.EndingAccess, err error) {
	for holder, end := range k.ends {
		if end.Soon {
			out = append(out, core.EndingAccess{Holder: holder, Name: "Bo\x1b[31mard", End: end})
		}
	}
	return out, k.fail
}

// The caller's own description names the accesses that end soon, with their names made safe to show. It still answers when they
// can't be read, since every page and command starts with it.
func TestMeNamesTheAccessesThatEndSoon(t *testing.T) {
	at := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	k := &keeper{ends: map[string]core.AccessEnd{"app_x": {At: &at, UnlessUsed: true, Soon: true}, "app_y": {At: &at}}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Devices = k })
	get := func() map[string]json.RawMessage {
		t.Helper()
		r := w.send(w.principal(core.ScopeOpsRead), http.MethodGet, "/v1/me", nil)
		var me map[string]json.RawMessage
		if err := json.Unmarshal([]byte(r.body), &me); err != nil || r.code != http.StatusOK {
			t.Fatalf("%d %s: %v", r.code, r.body, err)
		}
		return me
	}
	var list []struct{ Holder, Name string }
	if err := json.Unmarshal(get()["ending_soon"], &list); err != nil || len(list) != 1 || list[0].Holder != "app_x" || strings.Contains(list[0].Name, "\x1b") {
		t.Fatalf("ending soon: %+v %v", list, err)
	}
	k.ends, k.fail = nil, errors.New("no database")
	if me := get(); me["ending_soon"] != nil || me["principal"] == nil {
		t.Fatalf("without an answer: %v", me)
	}
}

// An app learns when its own access ends and where its person can keep it, with their name, and nothing of what they are here: not
// their roles, nor how they confirm. The person still does.
func TestWhatAnAppLearnsAboutItself(t *testing.T) {
	at := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	k := &keeper{own: &core.AccessEnd{At: &at, Soon: true}}
	w, _ := appsWorld(t, func(c *httpapi.Config) {
		c.Devices = k
		c.ConfirmSettings = &fakeConfirmSettings{cur: confirm.Settings{Method: core.ConfirmPerPerson}, needed: true}
	})
	me := func(app string, kind core.PrincipalKind) map[string]any {
		t.Helper()
		p := w.principal(core.ScopeOpsRead)
		p.Roles, p.App, p.Kind = []string{"owner"}, app, kind
		var me map[string]any
		if r := w.send(p, http.MethodGet, "/v1/me", nil); r.code != http.StatusOK || json.Unmarshal(r.body, &me) != nil {
			t.Fatalf("%d %s", r.code, r.body)
		}
		return me
	}
	app := me("app_x", ids.KindUser)
	if a, _ := app["access"].(map[string]any); a["ends_at"] != at.Format(time.RFC3339) || a["soon"] != true || !strings.HasSuffix(fmt.Sprint(app["access_page"]), "/apps") {
		t.Errorf("an app's own access: %v, %v", app["access"], app["access_page"])
	}
	if r, _ := app["roles"].([]any); r == nil || len(r) != 0 || app["confirmation_method"] != nil || app["passkey_needed"] != nil {
		t.Errorf("an app learns %v", app)
	}
	if app["principal"] == nil || app["workspace"] == nil {
		t.Errorf("an app doesn't learn whose it is: %v", app)
	}
	if u := me("", ids.KindUser); fmt.Sprint(u["roles"]) != "[owner]" || u["confirmation_method"] != "passkey" || u["passkey_needed"] != true {
		t.Errorf("the person themselves: %v", u)
	}
	if a := me("", ids.KindAgent); !strings.HasSuffix(fmt.Sprint(a["access_page"]), "/devices") {
		t.Errorf("an agent's page: %v", a["access_page"])
	}
	own := w.principal(core.ScopeOpsRead)
	own.Kind, own.ID = ids.KindAgent, core.PrincipalID(ids.New(ids.PrefixAgent))
	own.Chain = core.Chain{IDs: []core.PrincipalID{own.ID}} // nobody is behind it
	var ofWorkspace map[string]any
	if r := w.send(own, http.MethodGet, "/v1/me", nil); json.Unmarshal(r.body, &ofWorkspace) != nil || !strings.HasSuffix(fmt.Sprint(ofWorkspace["access_page"]), "/team/agents") {
		t.Errorf("the page of an agent of the workspace: %d %s", r.code, r.body)
	}
	p := w.principal(core.ScopeOpsRead)
	p.App, p.ActingUser = "app_x", &core.ActingUser{ID: core.UserID(p.ID), ExternalID: "customer", StatedBy: "app_x"}
	var user map[string]any
	if r := w.send(p, http.MethodGet, "/v1/me", nil); r.code != http.StatusOK || json.Unmarshal(r.body, &user) != nil || user["access"] == nil || user["access_page"] != nil {
		t.Errorf("a managed user, who can open no page here: %d %s", r.code, r.body)
	}
	k.own = nil
	if lent := me("app_x", ids.KindUser); lent["access"] != nil || lent["access_page"] != nil {
		t.Errorf("without an access of its own: %v", lent)
	}
}

// The caller's own description names the agents they are asked about, and who is asked instead, with names made safe to show; it still
// answers when they can't be read.
func TestMeNamesTheAgentsOneIsAskedAbout(t *testing.T) {
	at := time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)
	k := &keeper{about: []core.AskedAbout{{Agent: "agt_w", Name: "night\x1b[31mly", ChangedAt: at}, {Agent: "agt_v", Name: "digest", ChangedAt: at, Instead: "Ada\x1b[31m"}, {Agent: "agt_u", Name: "old"}}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Devices = k })
	get := func() (me struct {
		Principal string `json:"principal"`
		Asked     []struct {
			Agent, Name, Instead string
			ChangedAt            time.Time `json:"changed_at"`
		} `json:"asked_about"`
	}) {
		t.Helper()
		if r := w.send(w.principal(core.ScopeOpsRead), http.MethodGet, "/v1/me", nil); r.code != http.StatusOK || json.Unmarshal(r.body, &me) != nil {
			t.Fatalf("%d %s", r.code, r.body)
		}
		return me
	}
	a := get().Asked
	if len(a) != 3 || a[0].Agent != "agt_w" || !a[0].ChangedAt.Equal(at) || a[0].Instead != "" || !a[2].ChangedAt.IsZero() || !strings.HasPrefix(a[1].Instead, "Ada") || strings.Contains(a[0].Name+a[1].Instead, "\x1b") {
		t.Fatalf("asked about %+v", a)
	}
	k.fail = errors.New("no database")
	if me := get(); me.Asked != nil || me.Principal == "" {
		t.Fatalf("without an answer: %+v", me)
	}
}

// The caller's own description names what ended and why until the person has seen it, which takes no step-up.
func TestMeNamesTheAccessesThatEnded(t *testing.T) {
	at := time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)
	k := &keeper{ended: []core.EndedAccess{{Holder: "agt_x", Name: "Bo\x1b[31mard", At: at, Reason: problem.AuthorizationInactive}}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Devices = k })
	user := w.principal(core.ScopeOpsRead)
	var me struct {
		Ended []struct {
			Holder, Name, Reason string
			EndedAt              time.Time `json:"ended_at"`
		}
	}
	r := w.send(user, http.MethodGet, "/v1/me", nil)
	if err := json.Unmarshal(r.body, &me); err != nil || len(me.Ended) != 1 || me.Ended[0].Holder != "agt_x" || !me.Ended[0].EndedAt.Equal(at) ||
		me.Ended[0].Reason != "authorization_inactive" || strings.Contains(me.Ended[0].Name, "\x1b") {
		t.Fatalf("ended: %s %v", r.body, err)
	}
	if r := w.send(user, http.MethodPost, "/v1/me/accesses/agt_x/end_seen", nil); r.code != http.StatusNoContent || !slices.Equal(k.seen, []string{"agt_x"}) {
		t.Fatalf("seen: %d %s, %v", r.code, r.body, k.seen)
	}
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

	for method, what := range map[string]string{http.MethodPut: "/until_ended", http.MethodDelete: "/chosen_end"} {
		if r := w.send(user, method, path+what, nil); r.code != http.StatusUnauthorized ||
			r.problem()["code"] != string(problem.StepUpRequired) || len(k.asked) != 0 {
			t.Fatalf("%s without a step-up: %d %s, asked %v", what, r.code, r.body, k.asked)
		}
	}
	for _, c := range []struct {
		method, path string
		headers      []string
	}{
		{http.MethodPost, "/keep", nil},
		{http.MethodPut, "/until_ended", []string{"Kelso-Step-Up", stepUpHeader()}},
		{http.MethodDelete, "/until_ended", nil},
		{http.MethodDelete, "/chosen_end", []string{"Kelso-Step-Up", stepUpHeader()}},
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
	if want := []core.Keep{core.KeepNow, core.KeepUntilEnded, core.KeepByDefault, core.KeepWithoutChosenEnd}; !slices.Equal(k.asked, want) {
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
