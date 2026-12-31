package approvals

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// Who may see and decide an approval is limited by the connections of their login. One that has none left sees none.
func TestALoginWithoutAConnectionReachesNoApproval(t *testing.T) {
	sub := Subject{Connection: "con_a", Op: "github.issue.create@1"}
	for list, want := range map[string]bool{"": true, "con_a": true, "con_b": false, core.NoConnection: false} {
		var c core.Constraints
		if list != "" {
			c.Connections = []string{list}
		}
		if got := reaches(c, sub); got != want {
			t.Errorf("a login with %q: %v", list, got)
		}
	}
}
