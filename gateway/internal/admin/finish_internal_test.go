package admin

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"testing/synctest"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// If the log admits no more entries of the request, what the broker changed can't be stored with its entry: the caller
// learns that the broker may have acted, never of a success or a plain error that invites a retry.
func TestFinishWithoutAdmissionIsAnError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := audit.OneLimit(context.Background())
		for range 2 { // the limit, then the reserve
			_ = audit.Ran(ctx, "wsp_t", core.AuditAdmin, func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
		}
		a := &Admin{cfg: Config{Workspace: "wsp_t", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}}
		ran := false
		err := a.finish(ctx, "connection.refreshed", "usr_t", nil, func(context.Context) error { ran = true; return nil })
		var ke *kelso.Error
		if ran || !errors.As(err, &ke) || ke.Code != problem.UnknownOutcome || ke.Detail == "" || ke.Err == nil {
			t.Fatalf("ran %v, error %#v", ran, err)
		}
	})
}
