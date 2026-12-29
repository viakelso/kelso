package filter_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// 10 Budgets: rules and deterministic detectors on 10 KB of text, p95 < 5 ms.
func BenchmarkFilter10KB(b *testing.B) {
	text := strings.Repeat("Meeting at 12:30 in room 4021; the verification code is 482913, mail a@b.example, "+
		"see https://x.example/reset?token=Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D. ", 80)[:10<<10]
	out, _ := json.Marshal(map[string]any{"body": text})
	fm := screen.FieldMap{FreeText: []string{"body"}}
	c := screen.Connection{ID: "c", Label: "c", Rules: propRules, Locks: mailboxLocks("c")}
	f := filter.New()
	b.ResetTimer()
	for b.Loop() {
		f.FilterResponse(context.Background(), c, screen.Op{ID: "x"}, fm, out)
	}
}

// Adversarial input stays linear: many codes and keywords in one maximal field.
func TestAdversarialInputIsFast(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	text := strings.Repeat("otp 1234 code: 5678 [kelso:", (256<<10)/28)
	out, _ := json.Marshal(map[string]any{"body": text})
	start := time.Now()
	filter.New().FilterResponse(context.Background(), screen.Connection{ID: "c"}, screen.Op{ID: "x"},
		screen.FieldMap{FreeText: []string{"body"}}, out)
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
}
