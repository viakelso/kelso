package policy

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

// Setup mode never covers trust, tier-2 classification or turning the protection against steering off (30 Never in
// setup); every other change, loosening or not, is its to make.

const setupBase = "version: 1\nconnections: { billing: {}, github-org: {} }\n"

func setupDoc(t *testing.T, extra string) *Document {
	t.Helper()
	d, _, err := parseNamed([]byte(setupBase + extra))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSetupExcludedReasons(t *testing.T) {
	pat := `, services: { billing: { patterns: [{ id: billing.search, match: { http: { methods: [GET], path: "/v1/search/**" } }, as: read }] } }`
	for _, c := range []struct {
		name       string
		prev, next string
		want       string // a substring of a reason; "" for none
	}{
		{"a looser shortcut", "permissions: { shortcut: approve-writes }", "permissions: { read: allow, write: allow, outward: allow, high_risk: allow }", ""},
		{"full access", "permissions: { shortcut: approve-writes }", "permissions: { shortcut: full-access }", "permissions: changes kelso doesn't recognise run without a person"},
		{"steering turned on", "permissions: { read: allow, write: allow, outward: allow, high_risk: allow }", "permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask }", ""},
		{"steering turned off", "permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask }", "permissions: { read: allow, write: allow, outward: allow, high_risk: allow }", "permissions.steering"},
		{"steering off for a service", "permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask }",
			"permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask, services: { billing: { steering: off } } }", "permissions for billing"},
		{"steering stays off", "permissions: { shortcut: approve-writes }", "permissions: { read: allow, write: allow, outward: allow, high_risk: allow }", ""},
		{"a trusted org", "", "trust: { connectors: { github: { orgs: [acme] } } }", "trust"},
		{"a trusted domain", "", "trust: { connections: { billing: { domains: [corp.example] } } }", "trust"},
		{"a pattern", "permissions: { shortcut: trusted-writes }", "permissions: { shortcut: trusted-writes" + pat + " }", ": pattern billing.search"},
		{"a pattern removed", "permissions: { shortcut: trusted-writes" + pat + " }", "permissions: { shortcut: trusted-writes }", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := SetupExcludedReasons(setupDoc(t, c.prev), setupDoc(t, c.next))
			joined := byLabel(strings.Join(got, "; "))
			if c.want == "" && len(got) > 0 || c.want != "" && !strings.Contains(joined, c.want) {
				t.Fatalf("want %q, got %q", c.want, got)
			}
		})
	}
	// A new connection that follows the workspace's protection turns nothing off.
	prev, err := documentNamed([]byte("version: 1\nconnections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask }\n"))
	if err != nil {
		t.Fatal(err)
	}
	next := setupDoc(t, "permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask }")
	if got := SetupExcludedReasons(prev, next); len(got) != 0 {
		t.Fatalf("a new connection: %q", got)
	}
	// From nothing (the defaults): a trust section is still excluded.
	if got := SetupExcludedReasons(nil, setupDoc(t, "trust: { connectors: { github: { orgs: [acme] } } }")); len(got) == 0 {
		t.Fatal("trust from the defaults")
	}
}

// The store refuses an excluded activation made in setup mode, whatever route it came by, and takes the rest.
func TestSetupModeActivation(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	inMode := core.WithAdminVia(ctx, core.AdminVia{SetupMode: "stm_test", Agent: "agt_test"})
	activate := func(c context.Context, src string) error {
		v, err := e.s.Create(ctx, e.ta, owner, src)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.s.Activate(c, e.ta, v.Version, owner, "", true)
		return err
	}
	if err := activate(ctx, setupBase+"permissions: { shortcut: approve-writes, steering: ask }\n"); err != nil {
		t.Fatal(err)
	}
	// A loosening that isn't excluded.
	if err := activate(inMode, setupBase+"permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask }\n"); err != nil {
		t.Fatalf("a looser shortcut in setup mode: %v", err)
	}
	for name, src := range map[string]string{
		"full access":      "permissions: { shortcut: full-access, steering: ask }\n",
		"steering off":     "permissions: { read: allow, write: allow, outward: allow, high_risk: allow }\n",
		"trust":            "permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask }\ntrust: { connectors: { github: { orgs: [acme] } } }\n",
		"service steering": "permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask, services: { billing: { steering: off } } }\n",
	} {
		if err := activate(inMode, setupBase+src); code(err) != problem.ChangeSetNotAllowed {
			t.Fatalf("%s in setup mode: %v", name, err)
		}
		// The same change by the person directly, or through a change set, goes through the usual checks only.
		cs := core.WithAdminVia(ctx, core.AdminVia{ChangeSet: "chs_test", Agent: "agt_test"})
		if err := activate(cs, setupBase+src); err != nil {
			t.Fatalf("%s in a change set: %v", name, err)
		}
		if err := activate(ctx, setupBase+"permissions: { read: allow, write: allow, outward: allow, high_risk: allow, steering: ask }\n"); err != nil {
			t.Fatal(err)
		}
	}
}
