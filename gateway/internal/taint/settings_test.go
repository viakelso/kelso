package taint

import (
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/inject"
	"viakelso.com/kelso/screen/trust"
)

func TestSettingsModes(t *testing.T) {
	off := false
	s, err := Compile(policy.Trust{}, policy.Modes{
		Default: policy.ModeAudit,
		Connections: map[string]policy.ModeSpec{
			"work-github": {Mode: policy.ModeEnforce, Scopes: map[string]policy.Mode{
				"repo:acme/security-*": policy.ModePermissive, "repo:acme/security-core": policy.ModeEnforce}},
			"con_quiet": {Mode: policy.ModePermissive, Taint: &off},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	gh := screen.Connection{ID: "con_gh", Label: "work-github", Connector: "github"}
	for _, c := range []struct {
		partition string
		want      inject.Mode
	}{
		{"", inject.ModeEnforce},
		{"acme/api", inject.ModeEnforce},
		{"acme/security-research", inject.ModePermissive},
		{"acme/security-core", inject.ModeEnforce}, // two scopes match: the most restrictive wins
	} {
		con := gh
		if c.partition != "" {
			con.Partition = map[string]string{"repo": c.partition}
		}
		if got := s.Mode(con); got != c.want {
			t.Errorf("repo %q: %s, want %s", c.partition, got, c.want)
		}
	}
	if got := s.Mode(screen.Connection{ID: "con_other", Mode: "enforce"}); got != inject.ModeAudit {
		t.Errorf("default mode: %s (the filter's own mode must not count)", got)
	}
	if s.TaintOn(screen.Connection{ID: "con_quiet"}) || !s.TaintOn(gh) {
		t.Error("taint switch")
	}
	var none *Settings
	if none.Mode(gh) != inject.ModeAudit || !none.TaintOn(gh) || none.Trust(gh) != nil {
		t.Error("nil settings are not the defaults")
	}
}

func TestSettingsTrust(t *testing.T) {
	s, err := Compile(policy.Trust{
		Connectors:  map[string]policy.TrustSpec{"github": {Collaborators: true, Orgs: policy.List{"acme"}}},
		Connections: map[string]policy.TrustSpec{"mail": {Domains: policy.List{"corp.example"}}},
	}, policy.Modes{})
	if err != nil {
		t.Fatal(err)
	}
	gh := screen.Connection{ID: "con_1", Label: "gh", Connector: "github"}
	collab := trust.Author{Value: "x", Attrs: map[string]string{trust.AttrAssociation: "COLLABORATOR", trust.AttrPush: "true"}, Owner: "acme"}
	if !s.Trust(gh).Trusted(collab) {
		t.Error("connector trust not applied")
	}
	mail := screen.Connection{ID: "con_2", Label: "mail", Connector: "google"}
	if !s.Trust(mail).Trusted(trust.Author{Value: "a@corp.example"}) || s.Trust(mail).Trusted(collab) {
		t.Error("connection trust not applied alone")
	}
	if h := s.KnownHosts(mail); len(h) != 1 || h[0] != "corp.example" {
		t.Errorf("known hosts: %v", h)
	}
}

// What a service trusts under shared holds for its shared connections alone, beside what it trusts on all of them; a
// connection that isn't known to be shared gets only the latter.
func TestSettingsTrustOnSharedConnections(t *testing.T) {
	s, err := Compile(policy.Trust{Connectors: map[string]policy.TrustSpec{"google": {Domains: policy.List{"corp.example"},
		Shared: &policy.TrustSpec{Domains: policy.List{"partner.example"}}}}}, policy.Modes{})
	if err != nil {
		t.Fatal(err)
	}
	for _, shared := range []bool{true, false} {
		con := screen.Connection{ID: "con_1", Label: "mail", Connector: "google", Shared: shared}
		if !s.Trust(con).Trusted(trust.Author{Value: "a@corp.example"}) || s.Trust(con).Trusted(trust.Author{Value: "a@partner.example"}) != shared ||
			slices.Contains(s.KnownHosts(con), "partner.example") != shared || !slices.Contains(s.KnownHosts(con), "corp.example") {
			t.Errorf("shared %v: known hosts %v", shared, s.KnownHosts(con))
		}
	}
}

func TestCompileRejects(t *testing.T) {
	bad := []struct {
		tr policy.Trust
		m  policy.Modes
	}{
		{policy.Trust{Connectors: map[string]policy.TrustSpec{"x": {Domains: policy.List{"nodot"}}}}, policy.Modes{}},
		{policy.Trust{}, policy.Modes{Default: "loud"}},
		{policy.Trust{}, policy.Modes{Connections: map[string]policy.ModeSpec{"c": {Mode: "x"}}}},
		{policy.Trust{}, policy.Modes{Connections: map[string]policy.ModeSpec{"c": {Scopes: map[string]policy.Mode{"noscope": policy.ModeAudit}}}}},
		{policy.Trust{}, policy.Modes{Connections: map[string]policy.ModeSpec{"c": {Scopes: map[string]policy.Mode{"repo:x": ""}}}}},
	}
	for i, b := range bad {
		if _, err := Compile(b.tr, b.m); err == nil {
			t.Errorf("%d: accepted", i)
		}
	}
}
