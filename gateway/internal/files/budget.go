package files

import (
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// DefaultBudget is the gateway's global memory budget for file content held in memory: text screening buffers,
// inline content and MCP blobs (25 Streaming: default 64 MiB).
const DefaultBudget = 64 << 20

// BudgetRetryAfter is the retry_after of a request refused because the budget is spent now.
const BudgetRetryAfter = time.Second

// Budget implements core.FileBudget: a byte counter shared by every request of the gateway instance, with a fair part for
// each workspace once it is spent (core.Parts). Reserve never blocks. A reservation larger than the whole budget can
// never succeed and is file_too_large (413); one that only doesn't fit now, because other transfers of its workspace hold
// that part, is rate_limited (429) with retry_after (25 Streaming: "rate_limited with retry_after when it is spent").
type Budget struct {
	limit int64
	parts core.Parts
}

var _ core.FileBudget = (*Budget)(nil)

// NewBudget returns a budget of limit bytes (DefaultBudget when limit ≤ 0).
func NewBudget(limit int64) *Budget {
	if limit <= 0 {
		limit = DefaultBudget
	}
	return &Budget{limit: limit}
}

// Reserve implements core.FileBudget. The release function returns the bytes once, however often it is called.
func (b *Budget) Reserve(wsp core.WorkspaceID, n int64) (func(), error) {
	if n < 0 {
		return nil, kelso.New(problem.Internal, "negative file budget reservation")
	}
	if n > b.limit {
		return nil, kelso.New(problem.FileTooLarge, "larger than the gateway's file memory budget")
	}
	if !b.parts.Take(wsp, n, b.limit) {
		return nil, &kelso.Error{Code: problem.RateLimited, Detail: "the gateway's file memory budget is in use",
			RetryAfter: BudgetRetryAfter}
	}
	var once sync.Once
	return func() { once.Do(func() { b.parts.Give(wsp, n) }) }, nil
}

// Used is the number of bytes reserved now.
func (b *Budget) Used() int64 { return b.parts.Held() }

// Limit is the budget's size.
func (b *Budget) Limit() int64 { return b.limit }
