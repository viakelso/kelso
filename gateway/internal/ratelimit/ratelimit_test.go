package ratelimit

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := New[netip.Addr](Limit{Burst: 2, Every: time.Second})
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	now := time.Unix(0, 0)
	for i, want := range []bool{true, true, false} {
		if got, _ := l.Allow(a, now); got != want {
			t.Fatalf("take %d: %v", i, got)
		}
	}
	if _, wait := l.Allow(a, now); wait != time.Second {
		t.Fatalf("wait %v", wait)
	}
	if ok, _ := l.Allow(b, now); !ok {
		t.Fatal("addresses share a bucket")
	}
	if ok, _ := l.Allow(a, now.Add(time.Second)); !ok {
		t.Fatal("no refill")
	}
	if ok, _ := l.Allow(a, now.Add(time.Second)); ok {
		t.Fatal("refilled too much")
	}
	small := New[netip.Addr](Limit{Burst: 1, Every: time.Hour})
	for i := range maxKeys + 10 {
		small.Allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), now.Add(time.Duration(i)))
	}
	if len(small.keys) > maxKeys {
		t.Fatalf("%d keys", len(small.keys))
	}
}

func TestGauge(t *testing.T) {
	g := NewGauge[string](2)
	r1, ok1 := g.Acquire("a")
	_, ok2 := g.Acquire("a")
	_, ok3 := g.Acquire("a")
	_, okB := g.Acquire("b")
	if !ok1 || !ok2 || ok3 || !okB {
		t.Fatal("cap")
	}
	r1()
	r1() // idempotent
	if _, ok := g.Acquire("a"); !ok {
		t.Fatal("release")
	}
	if _, ok := g.Acquire("a"); ok {
		t.Fatal("double release freed two slots")
	}
}
