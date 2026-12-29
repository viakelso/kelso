package httpapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// What the web admin reads to confirm in the workspace's method. /v1/me names the method and when it last changed
// (every user sees a notice for 7 days after a switch, ADR-0027 §4), and so do the settings; an approval statement
// names its challenge's method.
func TestMeAndSettingsNameTheConfirmationMethod(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	fc := &fakeConfirmSettings{cur: confirm.Settings{Method: core.ConfirmUpstream, MethodChangedAt: &at}}
	w := newWorld(t, func(c *httpapi.Config) { c.ConfirmSettings = fc })
	var me gen.Me
	r := w.send(w.principal(), http.MethodGet, "/v1/me", nil)
	r.json(&me)
	if r.code != http.StatusOK || me.ConfirmationMethod == nil || *me.ConfirmationMethod != gen.ConfirmMethod(core.ConfirmUpstream) ||
		me.ConfirmationMethodChangedAt == nil || !me.ConfirmationMethodChangedAt.Equal(at) {
		t.Fatalf("me: %d %s", r.code, r.body)
	}
	var st gen.ConfirmationSettings
	r = w.send(w.principal(core.ScopeAdminUsers), http.MethodGet, "/v1/admin/settings/confirmations", nil)
	r.json(&st)
	if r.code != http.StatusOK || st.MethodChangedAt == nil || !st.MethodChangedAt.Equal(at) {
		t.Fatalf("settings: %d %s", r.code, r.body)
	}

	// Never changed: the method, and no time.
	fc.cur = confirm.Settings{Method: core.ConfirmPasskey}
	me = gen.Me{}
	w.send(w.principal(), http.MethodGet, "/v1/me", nil).json(&me)
	if me.ConfirmationMethod == nil || *me.ConfirmationMethod != gen.ConfirmMethod(core.ConfirmPasskey) || me.ConfirmationMethodChangedAt != nil {
		t.Fatalf("never changed: %+v", me)
	}
}

func TestStatementNamesItsMethod(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okComment
	me := w.principal()
	r := w.send(me, http.MethodPost, "/v1/connections/work-github/ops/github.issue.comment.create",
		map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	var ar gen.ApprovalRequired
	r.json(&ar)
	r = w.send(me, http.MethodPost, "/v1/approvals/statements", map[string]any{"approvals": []string{ar.Approval.Id}})
	var st gen.ApprovalStatement
	r.json(&st)
	if r.code != http.StatusOK || st.Method == nil || *st.Method != gen.ConfirmMethod(core.ConfirmPasskey) || (st.Floor != nil && *st.Floor) {
		t.Fatalf("statement: %d %s", r.code, r.body)
	}
}

// failingConfirmSettings can't read the settings (a store error, an unknown method stored).
type failingConfirmSettings struct{ fakeConfirmSettings }

func (f *failingConfirmSettings) Settings(context.Context) (confirm.Settings, error) {
	return confirm.Settings{}, kelso.New(problem.Internal, "settings unreadable")
}

// TestMeWithoutTheConfirmationSettings: /v1/me still answers when the settings can't be read, without the method.
// The page then asks in passkey; a confirmation the gateway refuses in the other method makes it read /v1/me again,
// and the confirmations themselves fail closed at the gateway.
func TestMeWithoutTheConfirmationSettings(t *testing.T) {
	w := newWorld(t, func(c *httpapi.Config) { c.ConfirmSettings = &failingConfirmSettings{} })
	var me gen.Me
	r := w.send(w.principal(), http.MethodGet, "/v1/me", nil)
	r.json(&me)
	if r.code != http.StatusOK || me.ConfirmationMethod != nil || me.ConfirmationMethodChangedAt != nil {
		t.Fatalf("me: %d %s", r.code, r.body)
	}
}
