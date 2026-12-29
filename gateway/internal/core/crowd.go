package core

import (
	"cmp"
	"container/heap"
	"container/list"
	"net/netip"
)

// Crowd is a table of entries that strangers fill, by client address, which knows whose entry makes room when it is
// full (Next). Every call takes time logarithmic in the entries. The zero Crowd is empty; it is not safe for concurrent
// use.
type Crowd[T any] struct {
	all  network[T]
	adds uint64
}

// CrowdEntry is an entry of a Crowd.
type CrowdEntry[T any] struct {
	Value T
	added uint64
	in    [len(crowdBits) + 1]place[T] // the whole Crowd, then its networks, widest first
}

// place is where an entry is in one network.
type place[T any] struct {
	n  *network[T]
	at *list.Element
}

// crowdBits are the network sizes Next compares, widest first. An IPv6 customer gets a /48, a /56 or a /64.
var crowdBits = [...]struct{ v4, v6 int }{{24, 48}, {32, 56}, {32, 64}}

// network is a client network: its entries, the oldest first, and the smaller networks it divides into.
type network[T any] struct {
	prefix  netip.Prefix
	entries list.List // of *CrowdEntry[T]
	parts   map[netip.Prefix]*network[T]
	busiest busiest[T] // parts, as a heap
	index   int        // in the busiest it is part of
}

func (n *network[T]) oldest() *CrowdEntry[T] {
	e, _ := n.entries.Front().Value.(*CrowdEntry[T])
	return e
}

// Len is how many entries there are.
func (c *Crowd[T]) Len() int { return c.all.entries.Len() }

// Add adds an entry of the client at a, the newest one. Entries without an address (the zero Addr) count as one network.
func (c *Crowd[T]) Add(a netip.Addr, v T) *CrowdEntry[T] {
	a = a.Unmap().WithZone("")
	c.adds++
	e := &CrowdEntry[T]{Value: v, added: c.adds}
	n := &c.all
	e.in[0] = place[T]{n, n.entries.PushBack(e)}
	for i, bits := range crowdBits {
		size := bits.v6
		if a.Is4() {
			size = bits.v4
		}
		p, _ := a.Prefix(size) // the zero Prefix without an address
		part := n.parts[p]
		if part == nil {
			part = &network[T]{prefix: p}
			if n.parts == nil {
				n.parts = map[netip.Prefix]*network[T]{}
			}
			n.parts[p] = part
			e.in[i+1] = place[T]{part, part.entries.PushBack(e)}
			heap.Push(&n.busiest, part)
		} else {
			e.in[i+1] = place[T]{part, part.entries.PushBack(e)}
			heap.Fix(&n.busiest, part.index)
		}
		n = part
	}
	return e
}

// Remove removes an entry, which must be in c.
func (c *Crowd[T]) Remove(e *CrowdEntry[T]) {
	for i, in := range e.in {
		in.n.entries.Remove(in.at)
		if i == 0 {
			continue
		}
		whole := e.in[i-1].n
		if in.n.entries.Len() == 0 {
			heap.Remove(&whole.busiest, in.n.index)
			delete(whole.parts, in.n.prefix)
		} else {
			heap.Fix(&whole.busiest, in.n.index)
		}
	}
}

// Next is the entry that makes room for another one, nil when there is none: the oldest of the busiest network, which is
// the /24 or /48 with the most entries, inside it the address or /56 with the most, then the /64. Between equals it is
// the one with the oldest entry. So a flood displaces itself, also one spread over the many /64 networks of one customer.
func (c *Crowd[T]) Next() *CrowdEntry[T] {
	if c.Len() == 0 {
		return nil
	}
	n := &c.all
	for len(n.busiest) > 0 {
		n = n.busiest[0]
	}
	return n.oldest()
}

// busiest is a heap of networks (container/heap), the one with the most entries first. While Remove takes an entry out,
// a network may be empty for a moment.
type busiest[T any] []*network[T]

func (b busiest[T]) Len() int { return len(b) }

func (b busiest[T]) Less(i, j int) bool {
	x, y := b[i], b[j]
	if c := cmp.Compare(x.entries.Len(), y.entries.Len()); c != 0 || x.entries.Len() == 0 {
		return c > 0
	}
	return x.oldest().added < y.oldest().added
}

func (b busiest[T]) Swap(i, j int) {
	b[i], b[j] = b[j], b[i]
	b[i].index, b[j].index = i, j
}

func (b *busiest[T]) Push(x any) {
	n, _ := x.(*network[T])
	n.index = len(*b)
	*b = append(*b, n)
}

func (b *busiest[T]) Pop() any {
	last := len(*b) - 1
	n := (*b)[last]
	(*b)[last] = nil
	*b = (*b)[:last]
	return n
}
