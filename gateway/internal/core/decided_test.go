package core

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
)

// A denial names the place that decided beside its code and detail, which stay as clients read them today.
func TestDecidedBy(t *testing.T) {
	for _, c := range []struct {
		rule, code string
		layer      kelso.Layer
		by         string
	}{
		{"hard.access_read", "policy_denied", kelso.LayerBroker, "broker_operator"},
		{"hard.constraints_ops", "policy_denied", kelso.LayerAuthorization, "grantor"},
		{"hard.constraints_connections", "policy_denied", kelso.LayerAuthorization, "grantor"},
		{"hard.no_connection_policy", "policy_denied", kelso.LayerWorkspace, "workspace_admin"},
		{"hard.personal_root", "policy_denied", kelso.LayerKelso, "nobody"},
		{"hard.connection_scope", "policy_denied", kelso.LayerKelso, "nobody"},
		{"hard.level", "policy_denied", kelso.LayerKelso, "nobody"},
		{"hard.chain_depth", "policy_denied", kelso.LayerKelso, "nobody"},
		{"taint.opaque_write", "taint_denied", kelso.LayerProtection, "workspace_admin"},
		{"bots-never-write", "policy_denied", kelso.LayerWorkspace, "workspace_admin"},
		{"policy.files.binary", "file_type_refused", kelso.LayerWorkspace, "workspace_admin"},
	} {
		e := Denial(Decision{Outcome: OutcomeDeny, DenyCode: c.code, Rules: []string{c.rule, "second"}, DecidedAs: []string{"github.issue.list"}})
		if string(e.Code) != c.code || e.Detail != c.rule+", decided as github.issue.list" {
			t.Errorf("%s: %+v", c.rule, e)
		}
		if d := e.DecidedBy(); d == nil || *d != (kelso.DecidedBy{Layer: c.layer, Rule: c.rule, ChangedBy: c.by}) {
			t.Errorf("%s: %+v", c.rule, d)
		}
		// Whoever clears the detail keeps the rule from the caller, and with it the place.
		e.Detail = ""
		if d := e.DecidedBy(); d != nil {
			t.Errorf("%s: told although the detail was cleared: %+v", c.rule, d)
		}
	}
	if d := (&kelso.Error{Code: problem.BrokerRefused, Refusal: grant.RefusalCeilingDenied}).DecidedBy(); d == nil || d.Layer != kelso.LayerBroker {
		t.Errorf("ceiling: %+v", d)
	}
	owners := Denial(Decision{Rules: []string{"connections.mine.owner.x"}, OwnersLimit: true, OwnerCalls: true})
	if d := owners.DecidedBy(); d == nil || *d != (kelso.DecidedBy{Layer: kelso.LayerConnection, Rule: owners.Rule, ChangedBy: "connection_owner", Caller: true}) {
		t.Errorf("the owner's: %+v", d)
	}
	for _, d := range []Decision{{Rules: []string{"policy.unavailable"}, DenyCode: "transient"}, {DenyCode: "policy_denied"}, {Rules: []string{"hard.later"}},
		{Rules: []string{"hard.http_path"}}, {Rules: []string{"hard.descriptor"}}} {
		if by := Denial(d).DecidedBy(); by != nil {
			t.Errorf("%+v: %+v", d, by)
		}
	}
}
