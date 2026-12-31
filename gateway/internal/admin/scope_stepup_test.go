package admin_test

import (
	"reflect"
	"testing"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
)

// What a passkey signs when it adopts or creates a connection names who may use it, shared or personal: the choice the
// passkey confirms. A scope the change refuses gets no line.
func TestConnectionScopeLines(t *testing.T) {
	me := core.Principal{Chain: core.Chain{IDs: []core.PrincipalID{"usr_me"}}}
	shared := []string{"Shared: the workspace's members may use it, as the policy allows."}
	mine := []string{"Personal: only you, and agents acting for you, may use it."}
	for _, c := range []struct {
		scope, owner string
		want         []string
	}{
		{"shared", "", shared},
		{"personal", "", mine},
		{"personal", "usr_me", mine},
		{"personal", "usr_bob", []string{"Personal: only user usr_bob, and agents acting for them, may use it."}},
		{"team", "", nil},
		{"", "", nil},
	} {
		if got := admin.ConnectionScopeLines(me, c.scope, c.owner); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s: %q, want %q", c.scope, c.owner, got, c.want)
		}
	}
}
