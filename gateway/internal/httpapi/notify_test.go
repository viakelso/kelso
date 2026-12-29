package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/notify"
)

// memNotify keeps settings in memory, applying Normalize as the service does.
type memNotify struct {
	set    map[core.UserID]notify.Settings
	dest   map[core.UserID]notify.Destination
	staged map[string]notify.Destination
	tests  int
}

func (m *memNotify) Stage(_ context.Context, _ core.WorkspaceID, _ core.UserID, d notify.Destination) (notify.Staged, error) {
	n, err := d.Normalize()
	if err != nil {
		return notify.Staged{}, kelso.New(problem.InvalidInput, err.Error())
	}
	sg := notify.Staged{ID: ids.New(ids.PrefixNotifyDest), Kind: n.Kind, Hint: n.Hint()}
	if n.Webhook != nil && (d.Webhook == nil || d.Webhook.Secret == "") {
		sg.WebhookSecret = n.Webhook.Secret
	}
	m.staged[sg.ID] = n
	return sg, nil
}

func (m *memNotify) Get(_ context.Context, _ core.WorkspaceID, u core.UserID) (notify.Settings, bool, error) {
	s, ok := m.set[u]
	return s, ok, nil
}

func (m *memNotify) Put(_ context.Context, _ core.WorkspaceID, u core.UserID, _ core.PrincipalID, up notify.Update) (notify.Settings, string, error) {
	s := m.set[u]
	if up.Staged != "" {
		d, ok := m.staged[up.Staged]
		if !ok {
			return s, "", kelso.New(problem.InvalidInput, "staged")
		}
		delete(m.staged, up.Staged)
		m.dest[u], s.Kind, s.Hint, s.Enabled, s.Detail = d, d.Kind, d.Hint(), true, notify.DetailMinimal
	}
	if up.Detail != nil {
		s.Detail = *up.Detail
	}
	if up.Reminder != nil {
		s.Reminder = *up.Reminder
	}
	m.set[u] = s
	return s, "", nil
}

func (m *memNotify) Delete(_ context.Context, _ core.WorkspaceID, u core.UserID, _ core.PrincipalID) error {
	delete(m.set, u)
	return nil
}

func (m *memNotify) Test(context.Context, core.WorkspaceID, core.UserID) error {
	m.tests++
	return nil
}

func TestNotificationRoutes(t *testing.T) {
	m := &memNotify{set: map[core.UserID]notify.Settings{}, dest: map[core.UserID]notify.Destination{},
		staged: map[string]notify.Destination{}}
	w := newWorld(t, func(c *httpapi.Config) { c.Notifications = m })
	w.authn.StepUp = func(_ core.Principal, _ [32]byte, a core.StepUpAssertion) error {
		if a.ChallengeID == "" {
			return kelso.New(problem.StepUpRequired, "")
		}
		return nil
	}
	stepUp := authn.EncodeStepUpHeader(core.StepUpAssertion{ChallengeID: ids.New(ids.PrefixConfirmChallenge), CredentialID: []byte{1},
		AuthenticatorData: []byte{2}, ClientDataJSON: []byte{3}, Signature: []byte{4}})
	web := w.principal()
	web.WebSession = ids.New(ids.PrefixWebSession)

	r := w.send(web, http.MethodGet, "/v1/me/notifications", nil)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"configured":false`) {
		t.Fatalf("get: %d %s", r.code, r.body)
	}
	// The secret is staged first, without a step-up: inert, sealed, answered uncached with a hint and an id.
	token := canary.TelegramBot("route")
	r = w.send(web, http.MethodPost, "/v1/me/notifications/destinations", map[string]any{"kind": "telegram",
		"telegram": map[string]any{"bot_token": token, "chat_id": "123456789"}})
	if r.code != http.StatusCreated || !strings.Contains(string(r.body), `"hint":"Telegram chat …6789"`) ||
		r.h.Get("Cache-Control") != "no-store" {
		t.Fatalf("stage: %d %s", r.code, r.body)
	}
	canary.AssertAbsent(t, "stage response", r.body)
	var sg struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(r.body, &sg); err != nil || ids.Check(ids.PrefixNotifyDest, sg.ID) != nil {
		t.Fatalf("staged id %q: %v", sg.ID, err)
	}
	if _, ok := m.set[core.UserID(w.user)]; ok {
		t.Fatal("staging changed the settings")
	}
	// The stepped-up PUT names the id: the request the step-up approves (and keeps) holds no secret.
	body := map[string]any{"destination": sg.ID, "reminder": "30m"}
	raw, _ := json.Marshal(body)
	canary.AssertAbsent(t, "stepped-up request", raw)
	if r = w.send(web, http.MethodPut, "/v1/me/notifications", body); r.code != http.StatusUnauthorized {
		t.Fatalf("put without step-up: %d %s", r.code, r.body)
	}
	r = w.send(web, http.MethodPut, "/v1/me/notifications", body, "Kelso-Step-Up", stepUp)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"hint":"Telegram chat …6789"`) ||
		!strings.Contains(string(r.body), `"reminder":"30m0s"`) {
		t.Fatalf("put: %d %s", r.code, r.body)
	}
	canary.AssertAbsent(t, "put response", r.body)
	if m.dest[core.UserID(w.user)].Telegram.BotToken != token {
		t.Fatal("the token did not reach the service")
	}
	r = w.send(web, http.MethodGet, "/v1/me/notifications", nil)
	canary.AssertAbsent(t, "get response", r.body)
	// Bad input is refused before the step-up is spent.
	bad := map[string]any{"kind": "telegram", "telegram": map[string]any{"bot_token": "nope", "chat_id": "1"}}
	if r = w.send(web, http.MethodPost, "/v1/me/notifications/destinations", bad); r.code != http.StatusBadRequest {
		t.Fatalf("bad token: %d %s", r.code, r.body)
	}
	for _, b := range []map[string]any{{"reminder": "soon"}, {"destination": "con_x"}} {
		if r = w.send(web, http.MethodPut, "/v1/me/notifications", b); r.code != http.StatusBadRequest {
			t.Fatalf("bad put %v: %d %s", b, r.code, r.body)
		}
	}
	// A webhook secret kelso makes comes back once, at staging, uncached.
	r = w.send(web, http.MethodPost, "/v1/me/notifications/destinations", map[string]any{"kind": "webhook",
		"webhook": map[string]any{"url": "https://hooks.example.org/kelso"}})
	if r.code != http.StatusCreated || !strings.Contains(string(r.body), `"webhook_secret":"whsec_`) || r.h.Get("Cache-Control") != "no-store" {
		t.Fatalf("webhook: %d %s %v", r.code, r.body, r.h)
	}
	if r = w.send(web, http.MethodPost, "/v1/me/notifications/test", nil); r.code != http.StatusNoContent || m.tests != 1 {
		t.Fatalf("test: %d %s", r.code, r.body)
	}
	// An agent, or a device's ordinary token, manages nothing here.
	agent := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixAgent)), Kind: ids.KindAgent,
		Level: core.LevelStandard, Chain: core.Chain{IDs: []core.PrincipalID{w.user, core.PrincipalID(ids.New(ids.PrefixAgent))}}}
	agent.Chain.IDs[1] = agent.ID
	for _, p := range []core.Principal{agent, w.principal()} {
		if r = w.send(p, http.MethodPost, "/v1/me/notifications/test", nil); r.code != http.StatusForbidden {
			t.Fatalf("%s: %d %s", p.Kind, r.code, r.body)
		}
		if r = w.send(p, http.MethodPost, "/v1/me/notifications/destinations", map[string]any{"kind": "ntfy",
			"ntfy": map[string]any{"topic": "kelso-x"}}); r.code != http.StatusForbidden {
			t.Fatalf("stage as %s: %d %s", p.Kind, r.code, r.body)
		}
	}
	if r = w.send(web, http.MethodDelete, "/v1/me/notifications", nil); r.code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", r.code, r.body)
	}
}
