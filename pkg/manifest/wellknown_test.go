package manifest

import (
	"slices"
	"testing"
)

func TestMatchWellKnown(t *testing.T) {
	for _, c := range []struct {
		pattern, host string
		want          bool
	}{
		{"*.atlassian.net", "acme.atlassian.net", true},
		{"*.atlassian.net", "a-1.atlassian.net", true},
		{"*.atlassian.net", "atlassian.net", false},
		{"*.atlassian.net", "a.b.atlassian.net", false},
		{"*.atlassian.net", "acme.atlassian.net.evil.example", false},
		{"*.atlassian.net", "acmeatlassian.net", false},
		{"*.atlassian.net", "-x.atlassian.net", false},
		{"*.atlassian.net", ".atlassian.net", false},
		{"gitlab.com", "gitlab.com", true},
		{"gitlab.com", "www.gitlab.com", false},
		{"gitlab.com", "gitlab.com.evil.example", false},
	} {
		if got := MatchWellKnown(c.pattern, c.host); got != c.want {
			t.Errorf("MatchWellKnown(%q, %q) = %v", c.pattern, c.host, got)
		}
	}
}

func TestCheckWellKnownPattern(t *testing.T) {
	for _, p := range []string{"gitlab.com", "*.atlassian.net", "*.eu.example.com"} {
		if err := CheckWellKnownPattern(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"", "com", "*.com", "*", "*.*.example.com", "a.*.example.com", "Gitlab.com", "x..com",
		"https://gitlab.com", "gitlab.com/", "gitlab.com:443", "**.example.com"} {
		if err := CheckWellKnownPattern(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

// configManifest is a manifest whose fence takes a host, and optionally a path segment, from config.
func configManifest(wellKnown []string, pathField bool) Manifest {
	m := Manifest{
		Config: []ConfigField{{Name: "host", Pattern: `[a-z0-9.-]+`, WellKnown: wellKnown}},
		Fence:  map[string][]string{"default": {"https://{config.host}/api/"}},
	}
	if pathField {
		m.Config = append(m.Config, ConfigField{Name: "org", Pattern: `[a-z0-9-]+`})
		m.Fence["default"] = []string{"https://{config.host}/api/{config.org}/"}
	}
	return m
}

func TestWellKnownConfig(t *testing.T) {
	m := configManifest([]string{"*.atlassian.net"}, false)
	for host, want := range map[string]bool{
		"acme.atlassian.net":  true,
		"jira.acme.example":   false,
		"atlassian.net":       false,
		"x.y.atlassian.net":   false,
		"ACME.atlassian.net":  false, // fails the field's pattern
		"acme.atlassian.net.": false,
	} {
		if got := WellKnownConfig(m, map[string]string{"host": host}); got != want {
			t.Errorf("host %q: %v", host, got)
		}
	}
	if WellKnownConfig(m, map[string]string{}) {
		t.Error("missing host is well-known")
	}
	if WellKnownConfig(m, map[string]string{"host": "acme.atlassian.net", "extra": "x"}) {
		t.Error("undeclared config is well-known")
	}
	if WellKnownConfig(configManifest(nil, false), map[string]string{"host": "acme.atlassian.net"}) {
		t.Error("a field without patterns is well-known")
	}
	// A config field the fence uses without patterns (here in the path) always needs a confirmation.
	if WellKnownConfig(configManifest([]string{"*.atlassian.net"}, true), map[string]string{"host": "acme.atlassian.net", "org": "o"}) {
		t.Error("a path field without patterns is well-known")
	}
	if WellKnownConfig(Manifest{Fence: map[string][]string{"default": {"https://api.github.com/"}}}, nil) {
		t.Error("a fence without config is well-known")
	}
}

func TestLintWellKnown(t *testing.T) {
	codes := func(m Manifest) []string {
		l := &linter{m: m}
		for i := range m.Config {
			l.wellKnown("config", m.Config[i])
		}
		var out []string
		for _, f := range l.fs {
			out = append(out, f.Code)
		}
		return out
	}
	if c := codes(configManifest([]string{"*.atlassian.net", "gitlab.com"}, false)); len(c) != 0 {
		t.Errorf("valid patterns: %v", c)
	}
	for name, m := range map[string]Manifest{
		"bad shape":   configManifest([]string{"*.com"}, false),
		"duplicate":   configManifest([]string{"gitlab.com", "gitlab.com"}, false),
		"not a host":  configManifest([]string{"Gitlab.com"}, false),
		"own pattern": {Config: []ConfigField{{Name: "host", Pattern: `[a-z]+\.internal`, WellKnown: []string{"gitlab.com"}}}, Fence: map[string][]string{"default": {"https://{config.host}/"}}},
		"path only":   {Config: []ConfigField{{Name: "org", WellKnown: []string{"gitlab.com"}}}, Fence: map[string][]string{"default": {"https://api.example.com/{config.org}/"}}},
	} {
		c := codes(m)
		if !slices.ContainsFunc(c, func(s string) bool { return s == "config_well_known_invalid" || s == "config_well_known_unused" }) {
			t.Errorf("%s: %v", name, c)
		}
	}
}
