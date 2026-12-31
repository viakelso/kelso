package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// newKeys is a DeviceAdmin that only gives agents new keys.
type newKeys struct {
	core.DeviceAdmin
	resets int
	bound  []core.AgentKeyRequest
}

func (k *newKeys) ResetAgentKey(_ context.Context, _ core.Principal, _ core.AgentID) (core.AgentKeyCode, error) {
	k.resets++
	return core.AgentKeyCode{Code: "BCDF-GHJK", ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
}

func (k *newKeys) BindAgentKey(_ context.Context, _ core.WorkspaceID, a core.AgentID, req core.AgentKeyRequest) ([]core.AgentLogin, error) {
	k.bound = append(k.bound, req)
	return []core.AgentLogin{{Agent: core.AgentRecord{ID: a}, RefreshTokens: map[string]string{"/v1": "first"}}}, nil
}

// Taking an agent's key away needs a fresh confirmation. The agent's machine has no login at that moment, so entering the code takes
// none; a stranger may try only a few times. Neither answer may stay in a cache.
func TestAgentKeyRoutes(t *testing.T) {
	k := &newKeys{}
	w, _ := appsWorld(t, func(c *httpapi.Config) {
		c.Devices = k
		c.DeviceLimit = &httpapi.RateLimit{Burst: 2, Every: 60e9}
	})
	user, path := w.principal(core.ScopeOpsRead), "/v1/agents/agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	if r := w.send(user, http.MethodPost, path+"/reset", nil); r.code != http.StatusUnauthorized ||
		r.problem()["code"] != string(problem.StepUpRequired) || k.resets != 0 {
		t.Fatalf("without a step-up: %d %s, %d resets", r.code, r.body, k.resets)
	}
	r := w.send(user, http.MethodPost, path+"/reset", nil, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusCreated || !strings.Contains(string(r.body), "BCDF-GHJK") || r.h.Get("Cache-Control") != "no-store" || k.resets != 1 {
		t.Fatalf("with a step-up: %d %v %s", r.code, r.h, r.body)
	}
	send := func() resp {
		return w.do(http.MethodPost, path+"/key", `{"code":"BCDF-GHJK"}`, "Content-Type", "application/json", "DPoP", "a.b.c", client, "cli")
	}
	for i := range 2 {
		r := send()
		var got struct {
			Logins []struct {
				RefreshTokens map[string]string `json:"refresh_tokens"`
			} `json:"logins"`
		}
		if err := json.Unmarshal(r.body, &got); r.code != http.StatusOK || err != nil || len(got.Logins) != 1 ||
			got.Logins[0].RefreshTokens["/v1"] != "first" || r.h.Get("Cache-Control") != "no-store" {
			t.Fatalf("try %d: %d %v %s", i, r.code, r.h, r.body)
		}
	}
	if b := k.bound[0]; b.Code != "BCDF-GHJK" || b.DPoP != "a.b.c" || b.Method != http.MethodPost || !strings.HasSuffix(b.URL, path+"/key") {
		t.Errorf("asked for %+v", b)
	}
	if r := send(); r.code != http.StatusTooManyRequests || len(k.bound) != 2 {
		t.Errorf("over the limit: %d, %d tries", r.code, len(k.bound))
	}
}
