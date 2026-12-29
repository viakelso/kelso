package core_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

func TestCrowdNext(t *testing.T) {
	flood := func(format string, n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf(format, i+1))
		}
		return out
	}
	for _, c := range []struct {
		name  string
		addrs []string // oldest first
		want  int
	}{
		{"alone", []string{"192.0.2.1"}, 0},
		{"scattered: the oldest", []string{"192.0.2.1", "198.51.100.1", "2001:db8::1"}, 0},
		{"one address", []string{"192.0.2.1", "198.51.100.1", "198.51.100.1"}, 1},
		{"a neighbour of the flood", []string{"198.51.100.2", "198.51.100.1", "198.51.100.1"}, 1},
		{"mapped addresses are IPv4", []string{"192.0.2.1", "198.51.100.1", "::ffff:198.51.100.1"}, 1},
		{"a /64", append([]string{"192.0.2.1"}, flood("2001:db8:0:1::%x", 3)...), 1},
		{"a /48, against two of one address", append([]string{"192.0.2.1", "192.0.2.1"}, flood("2001:db8:0:%x::1", 3)...), 2},
		{"a /56 inside a provider's /48", append([]string{"2001:db8:0:ff00::1"}, flood("2001:db8:0:%x::1", 3)...), 1},
		{"without an address", []string{"192.0.2.1", "", ""}, 1},
	} {
		var crowd core.Crowd[int]
		for i, s := range c.addrs {
			a, _ := netip.ParseAddr(s)
			crowd.Add(a, i)
		}
		if got := crowd.Next().Value; got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	var empty core.Crowd[int]
	if empty.Next() != nil || empty.Len() != 0 {
		t.Error("an empty crowd")
	}
}

// Over random additions and removals, Next is what the rule read literally gives.
func TestCrowdFollowsTheRule(t *testing.T) {
	type entry struct {
		addr netip.Addr
		e    *core.CrowdEntry[int]
	}
	state := uint32(1)
	below := func(n int) int { // a fixed sequence that looks random (xorshift)
		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5
		return int(state>>8) % n
	}
	var crowd core.Crowd[int]
	var open []entry // oldest first
	literal := func() int {
		left := slices.Clone(open)
		for _, bits := range [][2]int{{24, 48}, {32, 56}, {32, 64}} {
			network := func(e entry) netip.Prefix {
				n := bits[1]
				if e.addr.Is4() {
					n = bits[0]
				}
				p, _ := e.addr.Prefix(n)
				return p
			}
			count := map[netip.Prefix]int{}
			for _, e := range left {
				count[network(e)]++
			}
			most := network(left[0])
			for _, e := range left {
				if count[network(e)] > count[most] {
					most = network(e)
				}
			}
			left = slices.DeleteFunc(left, func(e entry) bool { return network(e) != most })
		}
		return left[0].e.Value
	}
	for i := range 5000 {
		if grow := 60 - len(open); below(60) < grow {
			var a netip.Addr
			switch below(5) {
			case 0, 1:
				a = netip.AddrFrom4([4]byte{192, 0, byte(below(4)), byte(below(3))})
			case 2, 3:
				a = netip.AddrFrom16([16]byte{0: 0x20, 5: byte(below(3)), 6: byte(below(3)), 7: byte(below(3)), 15: byte(below(2))})
			}
			open = append(open, entry{a, crowd.Add(a, i)})
		} else {
			at := below(len(open))
			crowd.Remove(open[at].e)
			open = slices.Delete(open, at, at+1)
		}
		if crowd.Len() != len(open) {
			t.Fatalf("step %d: %d entries, want %d", i, crowd.Len(), len(open))
		}
		if len(open) > 0 {
			if got, want := crowd.Next().Value, literal(); got != want {
				t.Fatalf("step %d: %d makes room, want %d", i, got, want)
			}
		}
	}
}

// BenchmarkCrowdFull is one more entry in a full table, each from a network of its own.
func BenchmarkCrowdFull(b *testing.B) {
	for _, size := range []int{1 << 10, 1 << 14, 1 << 18} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var crowd core.Crowd[struct{}]
			var i uint32
			add := func() {
				i++
				crowd.Add(netip.AddrFrom16([16]byte{0x20, 1, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}), struct{}{})
			}
			for range size {
				add()
			}
			for b.Loop() {
				crowd.Remove(crowd.Next())
				add()
			}
		})
	}
}
