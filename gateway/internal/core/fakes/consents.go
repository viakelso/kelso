package fakes

import (
	"context"

	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
)

// NoConsents is a consents.Loader of brokers that reported nothing, so nobody is refused anything.
func NoConsents(context.Context, core.WorkspaceID, ...core.ConnectionID) (consents.Known, error) {
	return nil, nil
}
