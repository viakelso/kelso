package core

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// InteractiveApp reports whether an app's own token reads under a separate reader session. Agents always raise
// their writing session. ManagedAutomation comes from the live check, so a change applies to already-issued tokens.
// A registration that cannot be read counts as automated.
func InteractiveApp(ctx context.Context, p Principal, apps AppRegistry) bool {
	if p.App == "" || p.Kind == ids.KindAgent || p.ClientID == "" {
		return false
	}
	if p.Ceiling != nil {
		return p.ManagedAutomation == AutomationInteractive
	}
	if apps == nil {
		return false
	}
	c, err := apps.Client(ctx, p.Workspace, p.ClientID)
	return err == nil && string(c.App) == p.App && c.Automation == AutomationInteractive
}
