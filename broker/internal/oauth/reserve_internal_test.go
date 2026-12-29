package oauth

import (
	"sync"
	"testing"
	"time"
)

// TestReserveIsAtomicWithTheCapacityCheck: sign-ins of one connection that begin together get exactly as many
// reservations as there is room for (two can't both pass the check and both register a client); a reservation counts
// until its authorization is added, which takes its room without a second check, or until it is released.
func TestReserveIsAtomicWithTheCapacityCheck(t *testing.T) {
	m := &Manager{c: Config{Now: time.Now}, pending: map[string]pendingAuth{}}
	const con = "con_a"
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		rooms []*reservation
	)
	for range 4 * MaxPendingPerConnection {
		wg.Go(func() {
			if r, err := m.reserve(con); err == nil {
				mu.Lock()
				rooms = append(rooms, r)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(rooms) != MaxPendingPerConnection {
		t.Fatalf("%d reservations, room for %d", len(rooms), MaxPendingPerConnection)
	}
	if _, err := m.reserve("con_b"); err != nil {
		t.Fatalf("another connection: %v", err)
	}
	// Every reserved sign-in adds its authorization, even though the connection is at its limit.
	for i, r := range rooms[1:] {
		if err := m.addPending(string(rune('a'+i)), pendingAuth{con: con}, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.addPending("x", pendingAuth{con: con}, nil); err == nil {
		t.Fatal("an authorization without a reservation was added past the limit")
	}
	// A released reservation frees its room once; adding with it afterwards checks capacity again.
	rooms[0].release()
	rooms[0].release()
	if m.reserved[con] != 0 || m.nreserved != 1 {
		t.Fatalf("reserved %d, in all %d", m.reserved[con], m.nreserved)
	}
	r, err := m.reserve(con)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.addPending("y", pendingAuth{con: con}, rooms[0]); err == nil {
		t.Fatal("a released reservation was used")
	}
	r.release()
}
