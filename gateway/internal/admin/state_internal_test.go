package admin

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// TestConnectionState: the app-facing state of each case the health report tells apart.
func TestConnectionState(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { x := now.Add(-d); return &x }
	brk, acct := "brk_a", "1234"
	healthy := func() healthInput {
		return healthInput{now: now, online: true, oauth: true, token: true,
			conn: store.Connection{ID: "con_a", Label: "work", Connector: "github", Status: "active", Health: "ok",
				HealthCheckedAt: ago(time.Hour), BrokerID: &brk, AccountID: &acct},
			activity: &store.ConnectionActivity{LastOkAt: ago(time.Minute)}}
	}
	probed := func(in *healthInput, code string) {
		in.conn.Health, in.conn.HealthCode, in.conn.HealthCheckedAt = "failing", code, ago(time.Second)
	}
	failed := func(in *healthInput, code, detail, refusal string) {
		in.activity.LastErrorAt, in.activity.LastErrorCode = ago(time.Second), code
		in.activity.LastErrorDetail, in.activity.LastErrorRefusal = detail, refusal
	}
	for _, tc := range []struct {
		name  string
		alter func(*healthInput)
		want  gen.ConnectionState
	}{
		{"healthy", func(*healthInput) {}, gen.ConnectionStateOk},
		{"never used", func(in *healthInput) { in.conn.Health, in.conn.HealthCheckedAt, in.activity = "unknown", nil, nil },
			gen.ConnectionStateUnchecked},
		{"no credential", func(in *healthInput) {
			in.conn.AccountID, in.conn.Health, in.conn.HealthCheckedAt, in.activity = nil, "unknown", nil, nil
		}, gen.ConnectionStateDisconnected},
		{"slot emptied at the broker", func(in *healthInput) { probed(in, grant.RefusalChangeRequired) }, gen.ConnectionStateDisconnected},
		{"the service refused the credential at a check", func(in *healthInput) { probed(in, grant.RefusalAccountProbeFailed) },
			gen.ConnectionStateNoAccess},
		{"a call got 401", func(in *healthInput) { failed(in, "upstream_error", "auth_invalid", "") }, gen.ConnectionStateNoAccess},
		{"another account", func(in *healthInput) { probed(in, grant.RefusalAccountMismatch) }, gen.ConnectionStateNoAccess},
		{"sign-in not renewed", func(in *healthInput) { failed(in, "broker_refused", "", grant.RefusalOAuthRefreshRejected) },
			gen.ConnectionStateSignInExpired},
		// A 403 on one item is that call's error, not the connection's state.
		{"a call got 403 on one item", func(in *healthInput) { failed(in, "source_forbidden", "", "") }, gen.ConnectionStateOk},
		{"policy denied a call", func(in *healthInput) { failed(in, "policy_denied", "r", "") }, gen.ConnectionStateOk},
		{"broker offline", func(in *healthInput) { in.online = false }, gen.ConnectionStateUnavailable},
		{"no broker yet", func(in *healthInput) { in.conn.BrokerID = nil }, gen.ConnectionStateUnavailable},
		{"disabled", func(in *healthInput) { in.conn.Status = "disabled" }, gen.ConnectionStateUnavailable},
		{"pending", func(in *healthInput) { in.conn.Status = "pending" }, gen.ConnectionStateUnavailable},
		{"removed", func(in *healthInput) { in.conn.Status = "removed"; in.online = false }, gen.ConnectionStateRemoved},
	} {
		in := healthy()
		tc.alter(&in)
		if got := connectionState(in.conn, report(in)); got != tc.want {
			t.Errorf("%s: %s, want %s (issues %+v)", tc.name, got, tc.want, report(in).Issues)
		}
	}
}

// TestStateAudience: a personal connection's state reaches only its owner's subscriptions; a shared one's any user's;
// an app's only with that user's consent ticking it; an agent's never.
func TestStateAudience(t *testing.T) {
	owner, other := ids.New(ids.PrefixUser), ids.New(ids.PrefixUser)
	app, agent := ids.New(ids.PrefixApp), ids.New(ids.PrefixAgent)
	consents := []store.AppConsentsForConnectionRow{{UserID: owner, AppID: app}}
	personal := stateAudience(store.Connection{ID: "con_p", Scope: "personal", OwnerUserID: &owner}, consents)
	shared := stateAudience(store.Connection{ID: "con_s", Scope: "shared"}, consents)
	for _, c := range []struct {
		name           string
		root, client   string
		personal, shrd bool
	}{
		{"owner's web session", owner, "kelso-web", true, true},
		{"owner's PAT", owner, "pat_x", true, true},
		{"owner's consented app", owner, app, true, true},
		{"owner's agent", owner, agent, false, false},
		{"another user", other, "kelso-cli", false, true},
		{"another user's use of the app", other, app, false, false},
		{"an agent as root", agent, agent, false, false},
	} {
		if got := personal.Reach(core.PrincipalID(c.root), c.client); got != c.personal {
			t.Errorf("personal, %s: %v", c.name, got)
		}
		if got := shared.Reach(core.PrincipalID(c.root), c.client); got != c.shrd {
			t.Errorf("shared, %s: %v", c.name, got)
		}
	}
}
