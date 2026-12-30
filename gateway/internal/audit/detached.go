package audit

import (
	"context"
	"time"
)

// DetachedTimeout bounds the write of an entry that must outlive its caller (Detached). It matches the server's
// shutdown grace, so a stalled database can't hold a request, or the store's close at shutdown, forever.
const DetachedTimeout = 30 * time.Second

// Detached returns a context for appending an entry of something that already ran (an execution, a file step), or of a
// refusal whose transaction rolled back, once the caller may have gone: ctx's values without its cancellation or deadline, bounded by DetachedTimeout instead.
func Detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), DetachedTimeout)
}
