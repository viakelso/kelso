package apps

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// ReturnOriginForTest exposes returnOrigin to the fuzz test.
var ReturnOriginForTest = returnOrigin

// URLKeysSeenForTest runs the logging a set fetched from url goes through before anything it verified is accepted;
// moved is what it returns when the app's key source is no longer url.
func (r *Registry) URLKeysSeenForTest(ctx context.Context, wsp core.WorkspaceID, app core.AppID, url string, keys tokens.ClientKeys, moved error) error {
	return r.urlKeysSeen(ctx, cacheKey{wsp: wsp, app: app, url: url}, keys, moved)
}

// OfferedOneForTest is offeredOne.
var OfferedOneForTest = offeredOne
