package mcp

import (
	"context"
	"testing"
	"time"
)

// TestPacer: a burst goes at once; past it, each request waits its turn at the rate, and the budget refills with
// time up to the burst.
func TestPacer(t *testing.T) {
	now := time.Unix(0, 0)
	p := newPacer(Budget{Burst: 2, Every: 100 * time.Millisecond})
	p.now = func() time.Time { return now }
	for i, want := range []time.Duration{0, 0, 100 * time.Millisecond, 200 * time.Millisecond} {
		if got := p.reserve(); got != want {
			t.Fatalf("request %d: wait %v, want %v", i, got, want)
		}
	}
	now = now.Add(time.Second) // the two queued ones have gone; the budget is full again, not more
	for i, want := range []time.Duration{0, 0, 100 * time.Millisecond} {
		if got := p.reserve(); got != want {
			t.Fatalf("after a pause, request %d: wait %v, want %v", i, got, want)
		}
	}
	if d := newPacer(Budget{}); d.b != ClientBudget {
		t.Fatalf("a zero budget is %+v, want ClientBudget", d.b)
	}
}

// TestPacerWait: wait returns at once within the burst, and gives up when the context ends.
func TestPacerWait(t *testing.T) {
	p := newPacer(Budget{Burst: 1, Every: time.Hour})
	if err := p.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := p.wait(ctx); err == nil {
		t.Fatal("waited an hour's turn without an error")
	}
}

// TestClientBudgetIsBelowTheGateways: the client keeps below mcpserver.DefaultRequestLimit (a burst of 120, one each
// 100ms), with room for requests of kelso mcp's own.
func TestClientBudgetIsBelowTheGateways(t *testing.T) {
	if ClientBudget.Burst >= 120 || ClientBudget.Every <= 100*time.Millisecond {
		t.Fatalf("ClientBudget %+v isn't below the gateway's", ClientBudget)
	}
}
