package keys

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// dekCache holds unwrapped DEKs for a short time (11 KeyWrapper interface: fewer backend calls). Entries are keyed
// by a hash of workspace, key reference, wrapped DEK and AAD, so a hit needs exactly the inputs that unwrapped it.
// Evicted DEKs are zeroed as far as Go allows; the threat model doesn't rely on it.
type dekCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	entries map[[32]byte]*dekEntry
	gens    map[ids.WorkspaceID]uint64 // bumped by purge; put refuses entries read under an older generation
}

type dekEntry struct {
	wsp     ids.WorkspaceID
	dek     []byte
	expires time.Time
}

func newDEKCache(ttl time.Duration, maxEntries int) *dekCache {
	return &dekCache{ttl: ttl, max: maxEntries, entries: map[[32]byte]*dekEntry{}, gens: map[ids.WorkspaceID]uint64{}}
}

func cacheKey(wsp ids.WorkspaceID, w Wrapped, aad []byte) [32]byte {
	h := sha256.New()
	for _, part := range [][]byte{[]byte(wsp), []byte(w.KeyRef), w.DEK, aad} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part))) //nolint:gosec // lengths of in-memory values fit
		h.Write(n[:])
		h.Write(part)
	}
	var k [32]byte
	h.Sum(k[:0])
	return k
}

// get returns a copy of a live entry.
func (c *dekCache) get(k [32]byte, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[k]
	if !ok {
		return nil, false
	}
	if !now.Before(e.expires) {
		c.evict(k, e)
		return nil, false
	}
	return append([]byte(nil), e.dek...), true
}

// generation returns the workspace's purge generation, to pass to put.
func (c *dekCache) generation(wsp ids.WorkspaceID) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gens[wsp]
}

// put stores a copy of dek unless the workspace was purged since gen was read (a key disabled while the DEK was being
// unwrapped). When full, expired entries go first, then arbitrary ones.
func (c *dekCache) put(k [32]byte, wsp ids.WorkspaceID, gen uint64, dek []byte, now time.Time) {
	if c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gens[wsp] != gen {
		return
	}
	if len(c.entries) >= c.max {
		for ek, e := range c.entries {
			if !now.Before(e.expires) {
				c.evict(ek, e)
			}
		}
		for ek, e := range c.entries {
			if len(c.entries) < c.max {
				break
			}
			c.evict(ek, e)
		}
	}
	if old, ok := c.entries[k]; ok {
		c.evict(k, old)
	}
	c.entries[k] = &dekEntry{wsp: wsp, dek: append([]byte(nil), dek...), expires: now.Add(c.ttl)}
}

// purge drops every entry of a workspace (key disabled, workspace shredded).
func (c *dekCache) purge(wsp ids.WorkspaceID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gens[wsp]++
	for k, e := range c.entries {
		if e.wsp == wsp {
			c.evict(k, e)
		}
	}
}

func (c *dekCache) evict(k [32]byte, e *dekEntry) {
	clear(e.dek)
	delete(c.entries, k)
}

func (c *dekCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
