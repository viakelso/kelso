package core

import (
	"context"
	"sync"
)

type answersKey struct{}

// answers are the brokers' answers one request holds in memory.
type answers struct {
	mu    sync.Mutex
	ended bool
	give  []func()
	times int64
}

// How many times its size an answer counts while its request is under way: for itself and for the copies made of it, the
// screened one and those in the response as it is written. Over MCP a result is in the response twice, as text and as
// structured content. A file read is in it once, but as base64. Measured with answers of 1 and 16 MiB when the first byte is written: 2.3 times and 5.6 times, and 5.1
// times for a file.
const (
	APICopies = 3
	MCPCopies = 6
)

// HoldAnswers returns a context in which brokers' answers count as held in memory until end, which runs once whoever
// asked has been answered: an answer is still there while it is screened and written, however slowly its client reads.
// Each counts so many times its size (APICopies, MCPCopies).
func HoldAnswers(ctx context.Context, times int64) (held context.Context, end func()) {
	a := &answers{times: times}
	return context.WithValue(ctx, answersKey{}, a), func() {
		a.mu.Lock()
		give := a.give
		a.ended, a.give = true, nil
		a.mu.Unlock()
		for _, g := range give {
			g()
		}
	}
}

// UntilAnswered runs give when ctx's request has been answered: at once if ctx is of none, or of one that has been.
func UntilAnswered(ctx context.Context, give func()) {
	if a, ok := ctx.Value(answersKey{}).(*answers); ok {
		a.mu.Lock()
		if !a.ended {
			a.give = append(a.give, give)
			a.mu.Unlock()
			return
		}
		a.mu.Unlock()
	}
	give()
}

// AnswerCopies is how many times its size an answer to ctx's request counts: once if ctx is of none.
func AnswerCopies(ctx context.Context) int64 {
	if a, ok := ctx.Value(answersKey{}).(*answers); ok {
		return a.times
	}
	return 1
}
