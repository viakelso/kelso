package httpapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// memRecovery keeps the recovery key's public half in memory, once.
type memRecovery struct{ pub []byte }

func (m *memRecovery) Status(context.Context) (core.RecoveryKey, error) {
	if m.pub == nil {
		return core.RecoveryKey{}, nil
	}
	return core.RecoveryKey{Set: true, Fingerprint: "abcd-efgh-ijkl-mnop"}, nil
}

func (m *memRecovery) Set(ctx context.Context, _ core.Principal, pub []byte) (core.RecoveryKey, error) {
	if m.pub != nil {
		return core.RecoveryKey{}, kelso.New(problem.Conflict, "set")
	}
	m.pub = pub
	return m.Status(ctx)
}

// TestRecoveryKeyRoutes: only the owner reads or sets the recovery key; setting needs a step-up and a 32-byte key,
// and a second set is a conflict (ADR-0045).
func TestRecoveryKeyRoutes(t *testing.T) {
	rec := &memRecovery{}
	w2 := newWorld(t, func(c *httpapi.Config) { c.Recovery = rec })
	var bound [32]byte
	w2.authn.StepUp = func(_ core.Principal, h [32]byte, a core.StepUpAssertion) error {
		if a.ChallengeID == "" {
			return kelso.New(problem.StepUpRequired, "")
		}
		bound = h
		return nil
	}
	owner := w2.principal(core.ScopeAdminUsers, core.ScopeAdminAudit)
	owner.Roles = []string{"owner"}
	admin := w2.principal(core.ScopeAdminUsers)
	admin.Roles = []string{"admin"}
	key := map[string]any{"public_key": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}

	if r := w2.send(admin, http.MethodGet, "/v1/admin/recovery-key", nil); r.code != http.StatusForbidden {
		t.Fatalf("an admin who isn't the owner: %d %s", r.code, r.body)
	}
	if r := w2.send(owner, http.MethodGet, "/v1/admin/recovery-key", nil); r.code != http.StatusOK || string(r.body) != "{\"set\":false}\n" {
		t.Fatalf("status: %d %s", r.code, r.body)
	}
	if r := w2.send(owner, http.MethodPut, "/v1/admin/recovery-key", key); r.code != http.StatusUnauthorized {
		t.Fatalf("without step-up: %d %s", r.code, r.body)
	}
	if r := w2.send(owner, http.MethodPut, "/v1/admin/recovery-key", map[string]any{"public_key": "short"}, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusBadRequest {
		t.Fatalf("a short key: %d %s", r.code, r.body)
	}
	if r := w2.send(admin, http.MethodPut, "/v1/admin/recovery-key", key, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden || rec.pub != nil {
		t.Fatalf("an admin sets it: %d %s", r.code, r.body)
	}
	if r := w2.send(owner, http.MethodPut, "/v1/admin/recovery-key", key, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || len(rec.pub) != 32 {
		t.Fatalf("set: %d %s", r.code, r.body)
	}
	if r := w2.send(owner, http.MethodPut, "/v1/admin/recovery-key", key, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusConflict {
		t.Fatalf("a second set: %d %s", r.code, r.body)
	}
	// The step-up was bound to this exact request: the PUT with this public key, so a passkey assertion for one
	// key can't set another.
	raw, _ := json.Marshal(key)
	want, err := authn.StepUpRequestHash(core.StepUpRequest{Workspace: string(w2.wsp), Method: http.MethodPut, Route: "/v1/admin/recovery-key", Params: map[string]string{}, Body: raw})
	if err != nil || bound != want {
		t.Fatal("the step-up isn't bound to the request with its public key")
	}
	other, _ := json.Marshal(map[string]any{"public_key": base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 9))})
	if h, _ := authn.StepUpRequestHash(core.StepUpRequest{Workspace: string(w2.wsp), Method: http.MethodPut, Route: "/v1/admin/recovery-key", Params: map[string]string{}, Body: other}); h == want {
		t.Fatal("two public keys bind the same step-up")
	}
}
