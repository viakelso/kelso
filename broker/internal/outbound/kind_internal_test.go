package outbound

import (
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/manifest"
)

// Only an explicit signal makes a bot: true or a non-empty string; anything else, or nothing, is a person.
func TestKindAt(t *testing.T) {
	for body, want := range map[string]string{
		`{"is_bot":true}`:       manifest.ActorBot,
		`{"bot_id":"B01"}`:      manifest.ActorBot,
		`{"is_bot":false}`:      manifest.ActorPerson,
		`{"bot_id":""}`:         manifest.ActorPerson,
		`{"is_bot":"false"}`:    manifest.ActorBot, // a non-empty string, as Slack's bot_id
		`{"is_bot":1}`:          manifest.ActorPerson,
		`{"is_bot":null}`:       manifest.ActorPerson,
		`{}`:                    manifest.ActorPerson,
		`not json`:              manifest.ActorPerson,
		`{"is_bot":{"x":true}}`: manifest.ActorPerson,
	} {
		ptr := "/is_bot"
		if strings.Contains(body, "bot_id") {
			ptr = "/bot_id"
		}
		if got := kindAt([]byte(body), ptr); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

// The admin mark (Mattermost's roles): only the exact word among the space-separated roles marks an administrator.
func TestAdminAt(t *testing.T) {
	a := &manifest.AccountAdmin{Pointer: "/roles", Word: "system_admin"}
	for body, want := range map[string]bool{
		`{"roles":"system_user system_admin"}`:   true,
		`{"roles":"system_admin"}`:               true,
		`{"roles":"system_user"}`:                false,
		`{"roles":"system_user system_admin_x"}`: false,
		`{"roles":["system_admin"]}`:             false,
		`{}`:                                     false,
	} {
		doc, ok := decode([]byte(body))
		if !ok {
			t.Fatalf("%s: not json", body)
		}
		if got := a.IsAdmin(func(p string) (any, bool) { return verify.Pointer(doc, p) }); got != want {
			t.Errorf("%s: %v, want %v", body, got, want)
		}
	}
	if (*manifest.AccountAdmin)(nil).IsAdmin(nil) {
		t.Error("no admin mark is not an administrator")
	}
}
