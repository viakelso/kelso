package manifest

import "testing"

// The server is part of who an account is only where the service numbers accounts per server; a wrong one, or none, makes
// two people's accounts on two servers look like one.
func TestAccountHost(t *testing.T) {
	yes, no := true, false
	m := func(per *bool, fence ...string) Manifest {
		return Manifest{Account: &Account{PerServer: per}, Fence: map[string][]string{"default": fence},
			Config: []ConfigField{{Name: "host", Pattern: `^[a-z0-9.-]+$`}}}
	}
	config := map[string]string{"host": "git.example.org"}
	for _, tc := range []struct {
		name   string
		m      Manifest
		config map[string]string
		want   string
	}{
		{"per server", m(&yes, "https://{config.host}/api/", "https://other.example.org/"), config, "git.example.org"},
		{"on a port", m(&yes, "https://{config.host}:8443/api/"), config, "git.example.org:8443"},
		{"the id names it", m(&no, "https://{config.host}/api/"), config, ""},
		{"one service", m(nil, "https://api.example.org/"), nil, ""},
		{"config missing", m(&yes, "https://{config.host}/api/"), nil, ""},
		{"no account", Manifest{Fence: map[string][]string{"default": {"https://api.example.org/"}}}, nil, ""},
	} {
		if got := AccountHost(tc.m, tc.config); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
