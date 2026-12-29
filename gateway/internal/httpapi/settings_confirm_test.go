package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// fakeConfirmSettings holds every change as the service does with a second admin; it refuses one without a step-up.
type fakeConfirmSettings struct {
	cur     confirm.Settings
	next    *confirm.Settings
	ack     bool
	stepped bool
	needed  bool
}

func (f *fakeConfirmSettings) Settings(context.Context) (confirm.Settings, error) { return f.cur, nil }

// Person is the method itself; per_person counts as passkey, which nobody lacks unless needed says so.
func (f *fakeConfirmSettings) Person(context.Context, core.UserID) (core.ConfirmMethod, bool, error) {
	if f.cur.Method == core.ConfirmPerPerson {
		return core.ConfirmPasskey, f.needed, nil
	}
	return f.cur.Method, false, nil
}

func (f *fakeConfirmSettings) Change(ctx context.Context, _ core.Principal, next confirm.Settings, o confirm.ChangeOptions) (confirm.Settings, *core.Approval, error) {
	f.next, f.ack, f.stepped = &next, o.Acknowledged, core.SteppedUp(ctx)
	if !f.stepped {
		return confirm.Settings{}, nil, kelso.New(problem.StepUpRequired, "")
	}
	return f.cur, &core.Approval{ID: "apr_cm", Op: core.OpSettingsConfirmations, Status: core.ApprovalPending}, nil
}

// The confirmation-settings routes: the same settings answer 200 without a step-up and reach no change; any other
// change is stepped up and answered 202 with the held approval.
func TestConfirmationSettingsRoutes(t *testing.T) {
	fc := &fakeConfirmSettings{cur: confirm.Settings{Method: core.ConfirmPasskey}}
	w := newWorld(t, func(c *httpapi.Config) { c.ConfirmSettings = fc })
	admin := w.principal(core.ScopeAdminUsers)

	if r := w.send(w.principal(core.ScopeOpsRead), http.MethodGet, "/v1/admin/settings/confirmations", nil); r.code != http.StatusForbidden {
		t.Fatalf("without admin:users: %d %s", r.code, r.body)
	}
	var got gen.ConfirmationSettings
	r := w.send(admin, http.MethodGet, "/v1/admin/settings/confirmations", nil)
	r.json(&got)
	if r.code != http.StatusOK || got.Method != gen.ConfirmSetting(core.ConfirmPasskey) || *got.FloorPasskey {
		t.Fatalf("get: %d %s", r.code, r.body)
	}
	// The PUT replaces every setting: one left out isn't taken as off, it is refused.
	for _, b := range []string{`{"method":"upstream","allow_password_only":false}`, `{"method":"upstream","floor_passkey":true}`} {
		r := w.send(admin, http.MethodPut, "/v1/admin/settings/confirmations", b, "Kelso-Step-Up", stepUpHeader())
		if r.code != http.StatusBadRequest || r.problem()["code"] != string(problem.InvalidInput) || fc.next != nil {
			t.Fatalf("a setting left out (%s): %d %s", b, r.code, r.body)
		}
	}
	// Unchanged: 200 as they are, no step-up, no change asked.
	r = w.send(admin, http.MethodPut, "/v1/admin/settings/confirmations", `{"method":"passkey","floor_passkey":false,"allow_password_only":false}`)
	if r.code != http.StatusOK || fc.next != nil {
		t.Fatalf("unchanged: %d %s", r.code, r.body)
	}
	// A change without a step-up is refused.
	body := `{"method":"upstream","floor_passkey":true,"allow_password_only":true,"acknowledged":true}`
	r = w.send(admin, http.MethodPut, "/v1/admin/settings/confirmations", body)
	if r.code != http.StatusUnauthorized || r.problem()["code"] != string(problem.StepUpRequired) {
		t.Fatalf("without step-up: %d %s", r.code, r.body)
	}
	// With one: held, 202 with the approval; the body reaches the service as sent.
	r = w.send(admin, http.MethodPut, "/v1/admin/settings/confirmations", body, "Kelso-Step-Up", stepUpHeader())
	var held gen.Approval
	r.json(&held)
	if r.code != http.StatusAccepted || held.Id != "apr_cm" || !fc.stepped || !fc.ack ||
		*fc.next != (confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true, AllowPasswordOnly: true}) {
		t.Fatalf("held: %d %s (%+v)", r.code, r.body, fc)
	}
}

// A first passkey under floor_passkey is held for a second owner or admin: the options route answers 202 with the
// approval, and the options once it is approved.
func TestAddPasskeyOptionsHeld(t *testing.T) {
	w := newWorld(t)
	w.passkeys.Held = &core.Approval{ID: "apr_enrol", Op: "kelso.passkey.enrol@1", Status: core.ApprovalPending}
	r := w.send(w.principal(), http.MethodPost, "/v1/me/passkeys/options", nil)
	var held gen.Approval
	r.json(&held)
	if r.code != http.StatusAccepted || held.Id != "apr_enrol" {
		t.Fatalf("held: %d %s", r.code, r.body)
	}
	w.passkeys.Held = nil
	if r := w.send(w.principal(), http.MethodPost, "/v1/me/passkeys/options", nil); r.code != http.StatusOK {
		t.Fatalf("approved: %d %s", r.code, r.body)
	}
}

// GET carries the settings' ETag; a PUT over settings that changed since (another owner's change, the host command)
// is a conflict whatever it asks, and reaches no change; with the current ETag it goes on.
func TestConfirmationSettingsIfMatch(t *testing.T) {
	fc := &fakeConfirmSettings{cur: confirm.Settings{Method: core.ConfirmPasskey}}
	w := newWorld(t, func(c *httpapi.Config) { c.ConfirmSettings = fc })
	admin := w.principal(core.ScopeAdminUsers)
	r := w.send(admin, http.MethodGet, "/v1/admin/settings/confirmations", nil)
	etag := r.h.Get("ETag")
	if r.code != http.StatusOK || etag == "" {
		t.Fatalf("get: %d %q", r.code, etag)
	}
	fc.cur.FloorPasskey = true // a concurrent change
	body := `{"method":"upstream","floor_passkey":true,"allow_password_only":false}`
	for _, b := range []string{body, `{"method":"passkey","floor_passkey":true,"allow_password_only":false}`} {
		r = w.send(admin, http.MethodPut, "/v1/admin/settings/confirmations", b, "Kelso-Step-Up", stepUpHeader(), "If-Match", etag)
		if r.code != http.StatusConflict || r.problem()["code"] != string(problem.Conflict) || fc.next != nil {
			t.Fatalf("stale If-Match (%s): %d %s", b, r.code, r.body)
		}
	}
	r = w.send(admin, http.MethodGet, "/v1/admin/settings/confirmations", nil)
	now := r.h.Get("ETag")
	if now == etag {
		t.Fatal("the ETag didn't change with the settings")
	}
	r = w.send(admin, http.MethodPut, "/v1/admin/settings/confirmations", body, "Kelso-Step-Up", stepUpHeader(), "If-Match", now)
	if r.code != http.StatusAccepted || fc.next == nil {
		t.Fatalf("current If-Match: %d %s", r.code, r.body)
	}
}
