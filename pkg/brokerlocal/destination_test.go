package brokerlocal_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// The lines are what clients seal under, so their form is fixed; and every part that decides where a credential goes
// changes them, while the ceiling, the account and the status don't: a sealed credential survives those.
func TestDestination(t *testing.T) {
	port := uint16(8443)
	files := brokerlocal.FileServers{"default": {{Scheme: "https", Host: "uploads.example.org", PathPrefix: "/"}}}
	rec := func() brokerlocal.ConnectionRecord {
		return brokerlocal.ConnectionRecord{ID: "con_a", Connector: "gitlab", Major: 1, Config: map[string]string{"host": "git.example.org"},
			Fence: map[string][]brokerlocal.FenceEntry{
				"oauth":   {{Scheme: "https", Host: "git.example.org", PathPrefix: "/oauth/token"}},
				"default": {{Scheme: "https", Host: "git.example.org", Port: &port, PathPrefix: "/api/v4/"}, {Scheme: "https", Host: "git.example.org", PathPrefix: "/api/graphql"}},
			}}
	}
	want := []string{
		"config host=git.example.org",
		"connector gitlab 1",
		"fence default https://git.example.org/api/graphql",
		"fence default https://git.example.org:8443/api/v4/",
		"fence oauth https://git.example.org/oauth/token",
		"files default https://uploads.example.org/",
	}
	if got := rec().Destination(files); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for name, tc := range map[string]struct {
		change func(*brokerlocal.ConnectionRecord)
		same   bool
	}{
		"connector":  {func(r *brokerlocal.ConnectionRecord) { r.Connector = "github" }, false},
		"major":      {func(r *brokerlocal.ConnectionRecord) { r.Major = 2 }, false},
		"config":     {func(r *brokerlocal.ConnectionRecord) { r.Config["host"] = "other.example.org" }, false},
		"fence host": {func(r *brokerlocal.ConnectionRecord) { r.Fence["default"][0].Host = "other.example.org" }, false},
		"fence port": {func(r *brokerlocal.ConnectionRecord) { r.Fence["default"][0].Port = nil }, false},
		"fence path": {func(r *brokerlocal.ConnectionRecord) { r.Fence["default"][0].PathPrefix = "/" }, false},
		"fence slot": {func(r *brokerlocal.ConnectionRecord) {
			r.Fence["app"] = r.Fence["oauth"]
			delete(r.Fence, "oauth")
		}, false},
		"account": {func(r *brokerlocal.ConnectionRecord) { r.Account = "7" }, true},
		"ceiling": {func(r *brokerlocal.ConnectionRecord) { r.Ceiling.Access = brokerlocal.AccessReadWrite }, true},
		"status":  {func(r *brokerlocal.ConnectionRecord) { r.Status = "disabled" }, true},
	} {
		r := rec()
		tc.change(&r)
		if same := slices.Equal(r.Destination(files), want); same != tc.same {
			t.Errorf("%s changed: same destination %v, want %v", name, same, tc.same)
		}
	}
}

// A server is shown as it is dialled: an IPv6 address in brackets, or its last group reads as the port.
func TestFenceEntryURL(t *testing.T) {
	port := uint16(8443)
	for want, e := range map[string]brokerlocal.FenceEntry{
		"https://[2001:db8::1]:8443/api/": {Scheme: "https", Host: "2001:db8::1", Port: &port, PathPrefix: "/api/"},
		"https://[2001:db8::1]/api/":      {Scheme: "https", Host: "2001:db8::1", PathPrefix: "/api/"},
		"imap://mail.example.org:8443":    {Scheme: "imap", Host: "mail.example.org", Port: &port},
	} {
		if got := e.URL(); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

// Servers is what a stored credential is kept for: the origins of its slot, the app's being those of the token endpoint, and
// the file hosts that get the slot's credential too.
func TestServers(t *testing.T) {
	port := uint16(8443)
	rec := brokerlocal.ConnectionRecord{Fence: map[string][]brokerlocal.FenceEntry{
		"default": {{Scheme: "https", Host: "b.example.org", PathPrefix: "/v1/"}, {Scheme: "https", Host: "b.example.org", PathPrefix: "/v2/"},
			{Scheme: "https", Host: "a.example.org", Port: &port}},
		"oauth": {{Scheme: "https", Host: "login.example.org", PathPrefix: "/token"}},
	}}
	files := brokerlocal.FileServers{"default": {{Scheme: "https", Host: "files.example.org", PathPrefix: "/"}}}
	for slot, want := range map[string][]string{
		"default": {"https://a.example.org:8443", "https://b.example.org", "https://files.example.org"},
		"app":     {"https://login.example.org"},
		"other":   {"https://a.example.org:8443", "https://b.example.org", "https://login.example.org"},
	} {
		if got := rec.Servers(slot, files); !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", slot, got, want)
		}
	}
}

// Who types a credential sees the file hosts apart, since the fence doesn't name them; one the fence already names is not
// said twice.
func TestDestinationServers(t *testing.T) {
	destination := []string{
		"config host=git.example.org",
		"connector gitlab 1",
		"fence default https://git.example.org/api/",
		"fence default https://uploads.example.org/",
		"fence oauth https://login.example.org/token",
		"files default https://files.example.org/",
		"files default https://uploads.example.org/",
	}
	for slot, want := range map[string][2][]string{
		"default": {{"https://git.example.org/api/", "https://uploads.example.org/"}, {"https://files.example.org/"}},
		"app":     {{"https://login.example.org/token"}, nil},
		"other":   {{"https://git.example.org/api/", "https://login.example.org/token", "https://uploads.example.org/"}, nil},
	} {
		servers, files := brokerlocal.DestinationServers(destination, slot)
		if !slices.Equal(servers, want[0]) || !slices.Equal(files, want[1]) {
			t.Errorf("%s: got %q and %q, want %q", slot, servers, files, want)
		}
	}
}
