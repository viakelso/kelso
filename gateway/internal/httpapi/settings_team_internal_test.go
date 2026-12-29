package httpapi

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/twoperson"
)

// The team settings' shape: GET gives the rule and the invite lifetime in effect with its default; a PUT changes one of
// them, and turning the rule off widens (step-up); whether a lifetime is longer is decided where it is written
// (twoperson).
func TestTeamSettingsShape(t *testing.T) {
	v := teamSettingsView(twoperson.Settings{TwoPerson: twoperson.On, InviteTTL: 3 * time.Hour})
	if v.TwoPerson == nil || *v.TwoPerson != gen.TeamSettingsTwoPersonOn || v.InviteTtl == nil || *v.InviteTtl != 3*3600 ||
		v.InviteTtlDefault == nil || *v.InviteTtlDefault != int(team.DefaultInviteTTL/time.Second) {
		t.Fatalf("view: %+v", v)
	}
	on, off := gen.TeamSettingsTwoPersonOn, gen.TeamSettingsTwoPersonOff
	ttl := func(n int32) *int32 { return &n }
	for _, c := range []struct {
		name   string
		body   gen.TeamSettings
		widens bool
		err    problem.Code
	}{
		{"rule on", gen.TeamSettings{TwoPerson: &on}, false, ""},
		{"rule off", gen.TeamSettings{TwoPerson: &off}, true, ""},
		{"shorter", gen.TeamSettings{InviteTtl: ttl(600)}, false, ""},
		{"the same", gen.TeamSettings{InviteTtl: ttl(3600)}, false, ""},
		{"longer", gen.TeamSettings{InviteTtl: ttl(7200)}, false, ""},
		{"both", gen.TeamSettings{TwoPerson: &on, InviteTtl: ttl(600)}, false, problem.InvalidInput},
		{"neither", gen.TeamSettings{}, false, problem.InvalidInput},
		{"a bad rule", gen.TeamSettings{TwoPerson: ptrTo(gen.TeamSettingsTwoPerson("maybe"))}, false, problem.InvalidInput},
		{"under a minute", gen.TeamSettings{InviteTtl: ttl(59)}, false, problem.InvalidInput},
	} {
		widens, err := teamSettingsWidens(c.body)
		if (c.err == "") != (err == nil) || (err != nil && kelso.CodeOf(err) != c.err) || (err == nil && widens != c.widens) {
			t.Errorf("%s: %v %v", c.name, widens, err)
		}
	}
}

func ptrTo[T any](v T) *T { return &v }
