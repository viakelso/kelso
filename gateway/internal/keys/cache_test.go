package keys

import (
	"bytes"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

func TestDEKCache(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c := newDEKCache(MaxDEKCacheTTL, 2)
	a, b := ids.WorkspaceID("wsp_a"), ids.WorkspaceID("wsp_b")
	k1 := cacheKey(a, Wrapped{DEK: []byte("w1"), KeyRef: "r"}, []byte("aad"))
	dek := []byte("0123456789abcdef0123456789abcdef")
	c.put(k1, a, c.generation(a), dek, now)

	got, ok := c.get(k1, now.Add(time.Minute))
	if !ok || !bytes.Equal(got, dek) {
		t.Fatal("miss")
	}
	got[0] ^= 1 // callers own their copy
	if again, _ := c.get(k1, now); again[0] != dek[0] {
		t.Fatal("cache shares memory with callers")
	}

	// Any input that differs misses: workspace, reference, wrapped DEK, AAD.
	for _, k := range [][32]byte{
		cacheKey(b, Wrapped{DEK: []byte("w1"), KeyRef: "r"}, []byte("aad")),
		cacheKey(a, Wrapped{DEK: []byte("w1"), KeyRef: "r2"}, []byte("aad")),
		cacheKey(a, Wrapped{DEK: []byte("w2"), KeyRef: "r"}, []byte("aad")),
		cacheKey(a, Wrapped{DEK: []byte("w1"), KeyRef: "r"}, []byte("aad2")),
		cacheKey(a, Wrapped{DEK: []byte("w1r"), KeyRef: ""}, []byte("aad")), // framing: no concatenation ambiguity
	} {
		if _, ok := c.get(k, now); ok {
			t.Fatal("hit for different inputs")
		}
	}

	// Expiry evicts and zeroes.
	stored := c.entries[k1].dek
	if _, ok := c.get(k1, now.Add(MaxDEKCacheTTL)); ok {
		t.Fatal("hit after ttl")
	}
	if !bytes.Equal(stored, make([]byte, len(stored))) || c.len() != 0 {
		t.Fatal("expired DEK not zeroed or not removed")
	}

	// Bounded size; purge by workspace.
	for i := range 5 {
		c.put(cacheKey(a, Wrapped{DEK: []byte{byte(i)}}, nil), a, c.generation(a), dek, now)
	}
	if c.len() > 2 {
		t.Fatalf("cache holds %d entries, max 2", c.len())
	}
	c.put(cacheKey(b, Wrapped{}, nil), b, c.generation(b), dek, now)
	c.purge(a)
	if c.len() != 1 {
		t.Fatalf("after purge: %d", c.len())
	}

	// A DEK read before a purge of its workspace is not stored afterwards (disable racing an unwrap).
	gen := c.generation(b)
	c.purge(b)
	kb := cacheKey(b, Wrapped{DEK: []byte("late")}, nil)
	c.put(kb, b, gen, dek, now)
	if _, ok := c.get(kb, now); ok {
		t.Fatal("stored a DEK read under an older generation")
	}
	c.put(kb, b, c.generation(b), dek, now)
	if _, ok := c.get(kb, now); !ok {
		t.Fatal("current generation not stored")
	}

	// TTL is clamped and 0 disables.
	m := New(nil, nil, WithDEKCacheTTL(time.Hour))
	if m.cache.ttl != MaxDEKCacheTTL {
		t.Fatalf("ttl %v", m.cache.ttl)
	}
	m = New(nil, nil, WithDEKCacheTTL(0))
	m.cache.put(k1, a, 0, dek, now)
	if m.cache.len() != 0 {
		t.Fatal("disabled cache stored")
	}
}
