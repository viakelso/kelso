package admin

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
)

// TestHealthReport covers report's rules one at a time: each case starts from a healthy connection and changes one
// input; the issues (code/fix) and the state must follow.
func TestHealthReport(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { x := now.Add(-d); return &x }
	later := now.Add(time.Second)
	brk, acct := "brk_a", "1234"
	healthy := func() healthInput {
		return healthInput{now: now, online: true, oauth: true, token: true,
			conn: store.Connection{ID: "con_a", Label: "work", Connector: "github", Status: "active", Health: "ok",
				HealthCheckedAt: ago(time.Hour), BrokerID: &brk, AccountID: &acct},
			activity: &store.ConnectionActivity{LastOkAt: ago(time.Minute)}}
	}
	failed := func(code, detail, refusal string) func(*healthInput) {
		return func(in *healthInput) {
			in.activity.LastErrorAt, in.activity.LastErrorCode = ago(time.Second), code
			in.activity.LastErrorDetail, in.activity.LastErrorRefusal = detail, refusal
			in.activity.LastErrorOp = "github.pull.merge@1"
		}
	}
	// probed is a probe that ran after the last call that worked, with this verdict.
	probed := func(in *healthInput, health, code string) {
		in.conn.Health, in.conn.HealthCode, in.conn.HealthCheckedAt = health, code, ago(time.Second)
	}
	for _, tc := range []struct {
		name  string
		alter func(*healthInput)
		state gen.ConnectionHealthReportState
		want  []string
	}{
		{"healthy", func(*healthInput) {}, "ok", nil},
		{"never used, account pinned", func(in *healthInput) {
			in.conn.Health, in.conn.HealthCheckedAt, in.activity = "unknown", nil, nil
		}, "unknown", []string{"unchecked/check_now"}},
		{"pending", func(in *healthInput) { in.conn.Status = "pending" }, "attention", []string{"pending/adopt"}},
		{"pending without a credential", func(in *healthInput) { in.conn.Status = "pending"; in.conn.AccountID = nil; in.activity = nil }, "attention", []string{"pending/adopt"}},
		{"shared person's token", func(in *healthInput) { in.personShared = true },
			"failing", []string{"person_token_shared/workspace_setting"}},
		{"shared, account kind unknown", func(in *healthInput) { in.personShared, in.kindUnknown = true, true },
			"failing", []string{"person_token_shared/check_now"}},
		{"disabled", func(in *healthInput) { in.conn.Status = "disabled"; in.online = false }, "inactive", []string{"disabled/enable"}},
		{"no broker yet", func(in *healthInput) { in.conn.BrokerID = nil }, "failing", []string{"broker_unassigned/broker_online"}},
		{"slot empty", func(in *healthInput) { probed(in, "failing", "change_required") },
			"failing", []string{"credential_missing/add_credential"}},
		{"slot empty, OAuth only", func(in *healthInput) {
			probed(in, "failing", "change_required")
			in.token = false
		}, "failing", []string{"credential_missing/reauth"}},
		// Its MCP tools work, so it isn't failing; the service's own operations can't run.
		{"only the MCP server's credential", func(in *healthInput) {
			in.conn.Health, in.conn.HealthCheckedAt, in.conn.AccountID, in.activity = "unknown", nil, nil, nil
			in.mcpOnly = true
		}, "attention", []string{"credential_missing/add_credential"}},
		{"another account", func(in *healthInput) { probed(in, "failing", "account_mismatch") },
			"failing", []string{"account_mismatch/reauth"}},
		{"account on another connection", func(in *healthInput) { probed(in, "failing", "account_pinned_elsewhere") },
			"failing", []string{"account_mismatch/none"}},
		{"another address of the account", func(in *healthInput) { probed(in, "failing", "account_renamed") },
			"failing", []string{"account_mismatch/reauth"}},
		{"probe refused, set by sign-in", func(in *healthInput) {
			probed(in, "failing", "account_probe_failed")
			in.activity.CredentialSource = credentialOAuth
		}, "failing", []string{"credential_rejected/reauth"}},
		{"probe refused, token-only connector", func(in *healthInput) {
			probed(in, "failing", "account_probe_failed")
			in.oauth = false
		}, "failing", []string{"credential_rejected/repaste"}},
		{"entered for another server", func(in *healthInput) {
			probed(in, "failing", "credential_moved")
			in.activity.CredentialSource = credentialPasted
		}, "failing", []string{"credential_rejected/repaste"}},
		{"entered for another server, by a call", failed("broker_refused", "credential_moved", "credential_moved"),
			"failing", []string{"credential_rejected/repaste"}},
		// The newest evidence wins, in both orders.
		{"probe refused, then a call worked", func(in *healthInput) {
			in.conn.Health, in.conn.HealthCode, in.conn.HealthCheckedAt = "failing", "account_probe_failed", ago(time.Hour)
		}, "ok", nil},
		{"call refused the credential after the probe passed", failed("upstream_error", "auth_invalid", ""),
			"failing", []string{"credential_rejected/reauth"}},
		{"call refused the credential, then a sign-in and a probe passed", func(in *healthInput) {
			failed("upstream_error", "auth_invalid", "")(in)
			in.activity.LastOkAt = ago(time.Hour)
			in.activity.LastErrorAt = ago(time.Minute)
			probed(in, "ok", "")
		}, "ok", nil},
		{"call failed, then Check now passed", func(in *healthInput) {
			failed("transient", "", "")(in)
			in.activity.LastOkAt = ago(time.Hour)
			in.activity.LastErrorAt = ago(time.Minute)
			probed(in, "ok", "")
		}, "ok", nil},
		{"policy denied, then a probe passed: still denied", func(in *healthInput) {
			failed("policy_denied", "", "")(in)
			in.activity.LastOkAt = ago(time.Hour)
			in.activity.LastErrorAt = ago(time.Minute)
			probed(in, "ok", "")
		}, "attention", []string{"policy_denied/policy_rule"}},
		{"probe passed, then a call failed", func(in *healthInput) {
			probed(in, "ok", "")
			in.conn.HealthCheckedAt = ago(time.Minute)
			failed("transient", "", "")(in)
		}, "attention", []string{"calls_failing/check_now"}},
		{"floor", failed("floor_denied", "", ""), "attention", []string{"floor_denied/none"}},
		{"taint", failed("taint_denied", "", ""), "attention", []string{"taint_denied/none"}},
		{"ceiling", failed("broker_refused", "ceiling_denied", "ceiling_denied"), "attention", []string{"ceiling_denied/widen_ceiling"}},
		{"ceiling without the action", func(in *healthInput) {
			failed("broker_refused", "ceiling_denied", "ceiling_denied")(in)
			in.conn.StoredCeiling = []byte(`{"access":"read_write","ops":["github.issue.*"]}`)
		}, "attention", []string{"ceiling_denied/widen_ceiling"}},
		{"rate limit over", failed("rate_limited", "", ""), "ok", nil},
		{"the broker's in-flight limit", func(in *healthInput) {
			failed("rate_limited", tunnelhub.InflightLimitDetail, "")(in)
			in.activity.RateLimitedUntil = &later
		}, "attention", []string{"rate_limited/wait"}},
		{"the gateway's response memory", func(in *healthInput) {
			failed("rate_limited", tunnelhub.ResponseMemoryDetail, "")(in)
			in.activity.RateLimitedUntil = &later
		}, "ok", nil},
		{"service error", failed("transient", "", ""), "attention", []string{"calls_failing/check_now"}},
		{"not found is the caller's", failed("not_found", "", ""), "ok", nil},
		{"error before the last success", func(in *healthInput) {
			failed("transient", "", "")(in)
			in.activity.LastErrorAt = ago(time.Hour)
		}, "ok", nil},
		{"watch sources failing, others paused by policy", func(in *healthInput) {
			in.watches = &store.ConnectionWatchSummaryRow{SourcesFailing: 2, WatchesActive: 1, WatchesPaused: 3,
				WatchesPausedPolicy: 2, StateReason: "auth_invalid", LastEventUnix: float64(now.Add(-time.Hour).Unix())}
		}, "attention", []string{"watch_failing/check_now", "watches_paused_by_policy/policy_rule"}},
		{"slow source", func(in *healthInput) { in.watches = &store.ConnectionWatchSummaryRow{SourcesDegraded: 1} },
			"ok", []string{"watch_degraded/wait"}},
		// Google ends a Testing app's sign-ins after 7 days: the broker's check or call says
		// oauth_refresh_rejected, and only a new sign-in helps.
		{"sign-in no longer renewed, by the check", func(in *healthInput) { probed(in, "failing", "oauth_refresh_rejected") },
			"failing", []string{"sign_in_expired/reauth"}},
		{"sign-in no longer renewed, by a call", failed("broker_refused", "oauth_refresh_rejected", "oauth_refresh_rejected"),
			"failing", []string{"sign_in_expired/reauth"}},
		{"sign-in no longer renewed, then a new sign-in passed", func(in *healthInput) {
			failed("broker_refused", "oauth_refresh_rejected", "oauth_refresh_rejected")(in)
			in.activity.LastOkAt = ago(time.Hour)
			in.activity.LastErrorAt = ago(time.Minute)
			probed(in, "ok", "")
		}, "ok", nil},
		{"the app's secret refused at renewal", failed("broker_refused", "oauth_client_rejected", "oauth_client_rejected"),
			"failing", []string{"credential_rejected/repaste"}},
		{"sources the shared app budget slows", func(in *healthInput) {
			in.watches = &store.ConnectionWatchSummaryRow{SourcesDegraded: 3, SourcesBudgetShared: 2,
				BudgetSharedConnections: 3, StateReason: "poll_budget_shared"}
		}, "attention", []string{"watch_budget_shared/loosen_watches", "watch_degraded/wait"}},
		{"errors before warnings", func(in *healthInput) {
			in.online = false
			failed("policy_denied", "", "")(in)
		}, "failing", []string{"broker_offline/broker_online", "policy_denied/policy_rule"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := healthy()
			tc.alter(&in)
			r := report(in)
			var got []string
			for _, i := range r.Issues {
				got = append(got, string(i.Code)+"/"+string(i.Fix.Action))
				if i.Fix.Command != nil && !shellSafe(*i.Fix.Command) {
					t.Errorf("fix command %q isn't safe to paste", *i.Fix.Command)
				}
				if i.Fix.Action == gen.ConnectionHealthFixActionWidenCeiling {
					want := " --allow-changes"
					if tc.name == "ceiling without the action" { // the flag leaves the list of actions as it is
						want = " --file FILE"
					}
					if i.Fix.Command == nil || !strings.HasSuffix(*i.Fix.Command, want) {
						t.Errorf("the ceiling's fix doesn't end in%s: %+v", want, i.Fix)
					}
				}
			}
			if string(r.State) != string(tc.state) || !slices.Equal(got, tc.want) {
				t.Fatalf("state %s issues %v, want %s %v", r.State, got, tc.state, tc.want)
			}
			if tc.name == "sources the shared app budget slows" &&
				(!strings.Contains(r.Issues[0].Summary, "with 2 other connections of the same account or app") ||
					r.Watches.BudgetSharedConnections == nil || *r.Watches.BudgetSharedConnections != 3) {
				t.Errorf("the shared budget isn't explained: %q, %v", r.Issues[0].Summary, r.Watches.BudgetSharedConnections)
			}
			if tc.name == "only the MCP server's credential" && !strings.Contains(r.Issues[0].Summary, "MCP") {
				t.Errorf("the stored MCP credential isn't named: %q", r.Issues[0].Summary)
			}
			if tc.name == "the broker's in-flight limit" && !strings.Contains(r.Issues[0].Summary, "its own limit, not the service's") {
				t.Errorf("the broker's limit read as the service's: %q", r.Issues[0].Summary)
			}
			if in.conn.Status == "pending" && r.Issues[0].Severity != gen.Warning {
				t.Errorf("a pending connection needs somebody: %+v", r.Issues[0])
			}
			// A locale kelso doesn't ship gets the English report.
			in.locale = "ru-RU"
			if other := report(in); !reflect.DeepEqual(other, r) {
				t.Errorf("ru-RU: %+v, want the English %+v", other, r)
			}
		})
	}
}

// A refused renewal of a Google sign-in explains the 7-day limit of a Testing app and how to lift it, from the
// connector's setup guide; the fix signs in again from the terminal.
func TestHealthSignInExpiredHelp(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	checked := now.Add(-time.Minute)
	brk, acct := "brk_a", "owner@example.com"
	in := healthInput{now: now, online: true, oauth: true, help: guideHelp("google"),
		conn: store.Connection{ID: "con_g", Label: "mail", Connector: "google", Status: "active", Health: "failing",
			HealthCode: "oauth_refresh_rejected", HealthCheckedAt: &checked, BrokerID: &brk, AccountID: &acct}}
	r := report(in)
	if len(r.Issues) != 1 || r.Issues[0].Code != gen.ConnectionHealthIssueCodeSignInExpired {
		t.Fatalf("issues %+v", r.Issues)
	}
	is := r.Issues[0]
	if is.Help == nil || !strings.Contains(*is.Help, "7 days") || !strings.Contains(*is.Help, "Publish app") {
		t.Fatalf("help %v", is.Help)
	}
	if is.Fix.Command == nil || *is.Fix.Command != "kelso connections oauth mail" || r.Credential.State != gen.ConnectionHealthCredentialStateRejected {
		t.Fatalf("fix %+v, credential %s", is.Fix, r.Credential.State)
	}
	// A locale the guide has no text in (ru: kelso ships English only) gets its English text.
	in.locale = "ru"
	if other := report(in).Issues[0]; other.Help == nil || *other.Help != *is.Help || *other.Fix.Command != *is.Fix.Command {
		t.Fatalf("ru help %v", other.Help)
	}
	// A connector whose guide says nothing about it gets no help.
	if guideHelp("slack")[grant.RefusalOAuthRefreshRejected].Text != "" {
		t.Fatal("slack help")
	}
}

// In a workspace that an app manages, nobody can enter the OAuth app, so no command to do so is offered.
func TestHealthOfTheHostsApp(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	checked := now.Add(-time.Minute)
	brk, acct := "brk_a", "1234"
	for _, code := range []string{grant.RefusalOAuthClientRejected, grant.RefusalCredentialMoved} {
		for _, managed := range []bool{false, true} {
			r := report(healthInput{now: now, online: true, oauth: true, managed: managed, help: guideHelp("github"),
				conn: store.Connection{ID: "con_a", Label: "work", Connector: "github", Status: "active", Health: "failing", HealthCode: code,
					HealthCheckedAt: &checked, BrokerID: &brk, AccountID: &acct},
				activity: &store.ConnectionActivity{CredentialSource: credentialOAuth}})
			if len(r.Issues) != 1 || r.Credential.State != gen.ConnectionHealthCredentialStateRejected {
				t.Fatalf("%s: %+v", code, r.Issues)
			}
			is := r.Issues[0]
			if toHost := is.Fix.Command == nil && is.Fix.Action == gen.ConnectionHealthFixActionNone && is.Help == nil &&
				strings.Contains(is.Summary, "broker pool") && strings.HasSuffix(is.Fix.Label, "github"); toHost != managed {
				t.Errorf("%s, managed %v: %+v", code, managed, is)
			}
		}
	}
}

// What isn't about the host's app stays as it was in a managed workspace: the sign-in of an MCP server has a client of its own, and
// a pasted credential has none. A call says itself whether it was about the host's app.
func TestHealthOfWhatIsNotTheHostsApp(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	before := now.Add(-time.Minute)
	brk, acct := "brk_a", "1234"
	for name, tc := range map[string]struct {
		probe, call, detail, source string
		mcpOnly, host               bool
	}{
		"a check of an MCP server's own client": {probe: grant.RefusalOAuthClientRejected, source: credentialOAuth, mcpOnly: true},
		"a pasted credential":                   {probe: grant.RefusalCredentialMoved, source: credentialPasted},
		"a call with an MCP server's client":    {call: grant.RefusalOAuthClientRejected, detail: grant.RefusalOAuthClientRejected, source: credentialOAuth},
		"a call with the host's app":            {call: grant.RefusalCredentialMoved, detail: "Nothing was sent: " + core.HostAppText, source: credentialOAuth, host: true},
	} {
		in := healthInput{now: now, online: true, oauth: true, managed: true, mcpOnly: tc.mcpOnly,
			conn:     store.Connection{ID: "con_a", Label: "work", Connector: "github", Status: "active", Health: "ok", BrokerID: &brk, AccountID: &acct},
			activity: &store.ConnectionActivity{CredentialSource: tc.source}}
		if tc.probe != "" {
			in.conn.Health, in.conn.HealthCode, in.conn.HealthCheckedAt = "failing", tc.probe, &before
		} else {
			in.activity.LastErrorAt, in.activity.LastErrorCode = &before, string(problem.BrokerRefused)
			in.activity.LastErrorRefusal, in.activity.LastErrorDetail = tc.call, tc.detail
		}
		r := report(in)
		if len(r.Issues) != 1 || (r.Issues[0].Summary == core.HostAppText) != tc.host {
			t.Errorf("%s: %+v", name, r.Issues)
		}
		v := gen.Connection{HealthCode: &tc.probe}
		if in.tellHost(&v); *v.HealthCode != tc.probe {
			t.Errorf("%s: the connection's page says %s", name, *v.HealthCode)
		}
	}
}

// TestHealthWatchTimes: the summary's Unix times become times, 0 none.
func TestHealthWatchTimes(t *testing.T) {
	w := watchesOf(&store.ConnectionWatchSummaryRow{LastEventUnix: 1_800_000_000.5})
	if w.LastEventAt == nil || w.LastEventAt.Unix() != 1_800_000_000 || w.FailingSince != nil {
		t.Fatalf("%+v", w)
	}
	if w := watchesOf(nil); w.LastEventAt != nil || w.Active != 0 {
		t.Fatalf("%+v", w)
	}
}

// TestHealthText: every English word is there, and any other locale, or none, gets English.
func TestHealthText(t *testing.T) {
	v := reflect.ValueOf(healthEn)
	for i := range v.NumField() {
		if f := v.Field(i); f.IsZero() {
			t.Errorf("healthEn.%s is empty", v.Type().Field(i).Name)
		}
	}
	for _, loc := range []string{"", "en", "en-GB", "de", "ru", "RU-ru"} {
		if healthText(loc) != &healthEn {
			t.Errorf("locale %q: wrong words", loc)
		}
	}
}

// shellSafe is the web admin's check for a command it shows to paste (web/apps/admin/src/lib/ui.tsx): printable
// ASCII and no shell metacharacters.
func shellSafe(s string) bool {
	for _, c := range []byte(s) {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	for _, c := range ";&|$`<>()\\!*?[]{}'\"" {
		if slices.Contains([]byte(s), byte(c)) {
			return false
		}
	}
	return s != ""
}

// TestBenignErrorsMatchActivity: the codes the view raises no issue for are the ones the pipeline throttles.
func TestBenignErrorsMatchActivity(t *testing.T) {
	if len(benignErrors) != len(pipeline.BenignActivity) {
		t.Fatalf("admin has %d benign codes, the pipeline %d", len(benignErrors), len(pipeline.BenignActivity))
	}
	for _, c := range benignErrors {
		if !pipeline.BenignActivity[problem.Code(c)] {
			t.Errorf("%s is benign in the view but not in the pipeline", c)
		}
	}
}
