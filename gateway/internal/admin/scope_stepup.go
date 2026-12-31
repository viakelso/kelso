package admin

import (
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// ConnectionScopeLines is what a passkey signs, beyond the summary, when it adopts or creates a connection: who may use
// it, with the scope and owner the change will apply (owner "": the caller). The step-up screen shows it under what
// the passkey signs and the logged summary ends with it. A scope the change refuses gets none.
func ConnectionScopeLines(p core.Principal, scope, owner string) []string {
	switch {
	case scope == brokerlocal.ScopePersonal && owner != "" && core.PrincipalID(owner) != p.Root():
		return []string{"Personal: only user " + owner + ", and agents acting for them, may use it."}
	case scope == brokerlocal.ScopePersonal:
		return []string{"Personal: only you, and agents acting for you, may use it."}
	case scope == brokerlocal.ScopeShared:
		return []string{"Shared: the workspace's members may use it, as the policy allows."}
	}
	return nil
}
