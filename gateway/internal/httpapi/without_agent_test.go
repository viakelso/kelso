package httpapi_test

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

type stater struct {
	core.DeviceAdmin
	asked []bool
}

func (s *stater) StateWithoutAgent(_ context.Context, _ core.Principal, _ core.PrincipalID, stated bool) error {
	s.asked = append(s.asked, stated)
	return nil
}

// Stating that no AI agent is behind a device takes a step-up, since a service may allow more then; taking it back takes none.
func TestWithoutAgentRoutes(t *testing.T) {
	s := &stater{}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Devices = s })
	user, path := w.principal(core.ScopeOpsRead), "/v1/me/devices/dev_aaaaaaaaaaaaaaaaaaaaaaaaaa/without_agent"
	if r := w.send(user, http.MethodPut, path, nil); r.code != http.StatusUnauthorized ||
		r.problem()["code"] != string(problem.StepUpRequired) || len(s.asked) != 0 {
		t.Fatalf("without a step-up: %d %s, asked %v", r.code, r.body, s.asked)
	}
	if r := w.send(user, http.MethodPut, path, nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusNoContent {
		t.Fatalf("stated: %d %s", r.code, r.body)
	}
	if r := w.send(user, http.MethodDelete, path, nil); r.code != http.StatusNoContent {
		t.Fatalf("taken back: %d %s", r.code, r.body)
	}
	if !slices.Equal(s.asked, []bool{true, false}) {
		t.Fatalf("asked %v", s.asked)
	}
}
