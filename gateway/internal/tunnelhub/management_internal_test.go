package tunnelhub

import (
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// A broker before 27 reports no mode and runs today's rules: remote. A mode this gateway doesn't know (a newer
// broker's) is shown as the strictest, local, never as remote.
func TestManagementOfMode(t *testing.T) {
	for in, want := range map[string]string{
		"":                        brokerlocal.ModeRemote,
		brokerlocal.ModeRemote:    brokerlocal.ModeRemote,
		brokerlocal.ModeConfirmed: brokerlocal.ModeConfirmed,
		brokerlocal.ModeLocal:     brokerlocal.ModeLocal,
		"remote-confirmed":        brokerlocal.ModeLocal,
		"sealed":                  brokerlocal.ModeLocal,
	} {
		if got := managementOf(in, nil).Mode; got != want {
			t.Errorf("mode %q: %q, want %q", in, got, want)
		}
	}
}

// The slot states a broker reports are kept by connection, with their times; malformed ones are dropped.
func TestCredentialSlotsOf(t *testing.T) {
	if credentialSlotsOf(nil) != nil {
		t.Fatal("no report: nil")
	}
	got := credentialSlotsOf([]*brokerv1.CredentialSlotState{
		{ConnectionId: "con_a", Slot: "default", Kind: "token", StoredAtUnix: 1000, Variant: "Text of the broker"},
		{ConnectionId: "con_a", Slot: "mcp", Kind: "oauth2", StoredAtUnix: 2000, ExpiresAtUnix: 5000, Variant: "oauth_app_read"},
		{ConnectionId: "nope", Slot: "default", Kind: "token"},
		{ConnectionId: "con_b", Slot: "", Kind: "token"},
	})
	a := got["con_a"]
	if len(got) != 1 || len(a) != 2 || a[1].Slot != "mcp" || a[1].Kind != "oauth2" ||
		!a[1].ExpiresAt.Equal(time.Unix(5000, 0)) || !a[1].StoredAt.Equal(time.Unix(2000, 0)) || !a[0].ExpiresAt.IsZero() ||
		a[0].Variant != "" || a[1].Variant != "oauth_app_read" {
		t.Fatalf("slots %+v", got)
	}
}
