package httpapi_test

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// logins answers an agent's login with what was asked for.
type logins struct {
	core.DeviceAdmin
	asked core.AgentLoginRequest
	// derives is what the login finds now of what its step-up shows; nil: it compares nothing.
	derives []string
}

func (l *logins) CreateAgentLogin(ctx context.Context, _ core.Principal, _ core.AgentID, r core.AgentLoginRequest) (core.AgentLogin, error) {
	l.asked = r
	if l.derives != nil {
		if err := core.ShownMatches(ctx, l.derives); err != nil {
			return core.AgentLogin{}, err
		}
	}
	return core.AgentLogin{Scopes: []string{}, Connections: r.Connections, May: r.May, RefreshTokens: map[string]string{}}, nil
}

func (l *logins) ListSignedIn(context.Context, core.Principal) ([]core.SignedInDevice, error) {
	return []core.SignedInDevice{{Kind: "agent", Connections: []string{"con_a"}, May: map[string][]string{"con_a": {"read"}}}, {Kind: "device"},
		{Kind: "agent", Connections: []string{}, LimitsUnreadable: true}}, nil
}

// The limit on a connection reaches whoever makes the login as it was sent, a list without a category too, which means
// something else than no limit; the answers show it, and leave it out where there is none.
func TestALoginsRightsOverTheAPI(t *testing.T) {
	l := &logins{}
	w := newWorld(t, func(c *httpapi.Config) { c.Devices = l })
	p := w.principal()
	p.WebSession = "wss_test"
	may := map[string][]string{"con_a": {"read", "write"}, "con_b": {}}
	r := w.send(p, http.MethodPost, "/v1/agents/agt_a/login", map[string]any{"connections": []string{"con_a", "con_b"}, "may": may}, "Kelso-Step-Up", stepUpHeader())
	var made struct {
		May map[string][]string `json:"may"`
	}
	if err := json.Unmarshal(r.body, &made); err != nil || r.code != http.StatusCreated || !maps.EqualFunc(made.May, may, slices.Equal) ||
		!maps.EqualFunc(l.asked.May, may, slices.Equal) {
		t.Errorf("%d %s, asked for %v", r.code, r.body, l.asked.May)
	}
	if r := w.send(p, http.MethodGet, "/v1/me/devices", nil); r.code != http.StatusOK || !strings.Contains(string(r.body), `"may":{"con_a":["read"]}`) ||
		strings.Count(string(r.body), `"may"`) != 1 || strings.Count(string(r.body), `"connections":[]`) != 1 || strings.Count(string(r.body), `"limits_unreadable":true`) != 1 {
		t.Errorf("%d %s", r.code, r.body)
	}
}

// What the step-up showed reaches the login through the route, which compares it with what it finds now.
func TestALoginComparesWhatItsStepUpShowed(t *testing.T) {
	l := &logins{derives: []string{"what it finds now"}}
	w := newWorld(t, func(c *httpapi.Config) { c.Devices = l })
	w.authn.Shown = func([32]byte) []string { return []string{"what the step-up showed"} }
	p := w.principal()
	p.WebSession = "wss_test"
	body := map[string]any{"connections": []string{"con_a"}}
	if r := w.send(p, http.MethodPost, "/v1/agents/agt_a/login", body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusConflict {
		t.Errorf("a login over what has changed: %d %s", r.code, r.body)
	}
	l.derives = []string{"what the step-up showed"}
	if r := w.send(p, http.MethodPost, "/v1/agents/agt_a/login", body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusCreated {
		t.Errorf("a login over what it showed: %d %s", r.code, r.body)
	}
}
