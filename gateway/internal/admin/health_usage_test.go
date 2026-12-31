package admin

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// The limit is one for all connections that use the same app, so the warning goes by the sum. Another connection's callers are
// never named, since it may be somebody's personal one, and yesterday's calls don't count.
func TestHealthUsage(t *testing.T) {
	now := time.Date(2027, 1, 15, 7, 0, 0, 0, time.UTC) // the 14th at the service
	daily := func(calls int) *manifest.DailyLimit {
		return &manifest.DailyLimit{Calls: calls, TimeZone: "America/Los_Angeles", URL: "https://demo.example/limits"}
	}
	servers := manifest.MCPServers{{ID: "mail", Daily: daily(100)}, {ID: "files", Daily: daily(1000)}, {ID: "free"}}
	row := func(con, connector, server, day, consumer string, used int64) store.MCPUsageSinceRow {
		return store.MCPUsageSinceRow{ConnectionID: con, Connector: connector, Server: server, Day: day, Consumer: consumer, Used: used}
	}
	rows := []store.MCPUsageSinceRow{
		row("con_a", "demo", "mail", "2027-01-14", "programs", 30), row("con_a", "demo", "mail", "2027-01-14", "app_01", 9),
		row("con_b", "demo", "mail", "2027-01-14", "app_02", 40), row("con_a", "demo", "mail", "2027-01-13", "programs", 500),
		row("con_c", "other", "mail", "2027-01-14", "programs", 500), row("con_a", "demo", "files", "2027-01-14", "programs", 90),
	}
	c := store.Connection{ID: "con_a", Label: "work", Connector: "demo", Status: "active", Health: "ok"}
	us := usageOf(servers, c, rows, now)
	if len(us) != 2 || us[0].Used == nil || *us[0].Used != 39 || usedByAll(us[0]) != 79 || us[0].Limit != 100 ||
		!us[0].ResetsAt.Equal(time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)) ||
		!slices.Equal(us[0].Callers, []gen.ConnectionHealthCaller{{Consumer: "programs", Used: 30}, {Consumer: "app_01", Used: 9}}) {
		t.Fatalf("%+v", us)
	}
	near := func(us []gen.ConnectionHealthUsage) bool {
		r := report(healthInput{conn: c, now: now, online: true, usage: us})
		return slices.ContainsFunc(r.Issues, func(i gen.ConnectionHealthIssue) bool {
			return i.Code == gen.ConnectionHealthIssueCodeDailyLimitNear && i.Severity == gen.Warning
		})
	}
	if near(us) {
		t.Error("a warning at 79 percent")
	}
	// Nothing counted isn't zero: the number is left out, for this connection and for all.
	if us := usageOf(servers, store.Connection{ID: "con_d", Connector: "demo"}, rows, now); us[0].Used != nil || usedByAll(us[0]) != 79 || len(us[0].Callers) != 0 {
		t.Errorf("a connection without a count: %+v", us[0])
	}
	if us := usageOf(servers, c, rows, now.AddDate(0, 0, 1)); us[0].Used != nil || us[0].UsedByAll != nil || near(us) {
		t.Errorf("a day without a count: %+v", us[0])
	}
	rows[2].Used++
	if !near(usageOf(servers, c, rows, now)) {
		t.Error("no warning at 80 percent")
	}
}
