// Package poolwire holds what a broker pool and the gateway must compute alike (pool.proto; docs/design/37, Broker pool):
// the message a store's offer is signed over, and the digest of what a store has to catch up with. The vectors in
// api/testvectors/pool.json fix both.
package poolwire

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
)

// Protocol is PoolHello.protocol.
const Protocol = 1

const (
	// NonceSize is the size of PoolWelcome.nonce and of StorePermit.permit.
	NonceSize = 32
	// PerPart is the most retirements one frame holds.
	PerPart = 2000
	// MaxParts bounds what a receiver collects for one store.
	MaxParts = 500
	// maxNumber is the largest number of a sign-in: numbers beyond 2^53 aren't exact in JSON.
	maxNumber = 1<<53 - 1
)

// ErrInvalid is returned for a list that isn't whole, or names something impossible.
var ErrInvalid = errors.New("poolwire: invalid list")

// Offer is what a store's identity key signs when its pool offers it.
type Offer struct {
	Pool       string // the pool's broker id
	Epoch      uint64 // of the pool's present connection
	Nonce      []byte // PoolWelcome.nonce
	Enrolment  string
	Workspace  string
	Broker     string
	App        string
	Identity   []byte
	Sealing    []byte
	SealingSig []byte
	CSR        []byte
}

// OfferMessage is the message the signature of a StoreOffer is over. Each part is preceded by its length, so that no two
// offers give the same message.
func OfferMessage(o Offer) []byte {
	b := []byte("kelso-pool-offer-v1")
	b = binary.BigEndian.AppendUint64(b, o.Epoch)
	for _, p := range [][]byte{o.Nonce, []byte(o.Pool), []byte(o.Enrolment), []byte(o.Workspace), []byte(o.Broker), []byte(o.App),
		o.Identity, o.Sealing, o.SealingSig, o.CSR} {
		b = appendPart(b, p)
	}
	return b
}

// VerifyOffer reports whether the offer is signed by its own identity key.
func VerifyOffer(o Offer, sig []byte) bool {
	return len(o.Identity) == ed25519.PublicKeySize && ed25519.Verify(o.Identity, OfferMessage(o), sig)
}

// Retirement says that every sign-in of a slot up to a number is destroyed.
type Retirement struct {
	Connection, Slot string
	UpTo             uint64
}

// List is a StoreStanding or a StoreWord as a whole.
type List struct {
	Highest uint64
	Retired []Retirement
}

// Check returns ErrInvalid for a list with an impossible number, or with a slot that is named twice. A store's own standing
// may name no number above its highest either: every order raises that.
func (l List) Check() error {
	if l.Highest > maxNumber {
		return ErrInvalid
	}
	seen := map[[2]string]bool{}
	for _, r := range l.Retired {
		k := [2]string{r.Connection, r.Slot}
		if r.Connection == "" || r.Slot == "" || r.UpTo == 0 || r.UpTo > l.Highest || seen[k] {
			return ErrInvalid
		}
		seen[k] = true
	}
	return nil
}

// Digest names the list, whatever its order.
func (l List) Digest() []byte {
	rs := slices.SortedFunc(slices.Values(l.Retired), func(a, b Retirement) int {
		return cmp.Or(cmp.Compare(a.Connection, b.Connection), cmp.Compare(a.Slot, b.Slot), cmp.Compare(a.UpTo, b.UpTo))
	})
	b := binary.BigEndian.AppendUint64([]byte("kelso-pool-word-v1"), l.Highest)
	for _, r := range rs {
		b = appendPart(appendPart(b, []byte(r.Connection)), []byte(r.Slot))
		b = binary.BigEndian.AppendUint64(b, r.UpTo)
	}
	sum := sha256.Sum256(b)
	return sum[:]
}

// Parts splits the list for the wire. There is always one part, also for a list without retirements.
func (l List) Parts() [][]Retirement {
	if len(l.Retired) == 0 {
		return [][]Retirement{nil}
	}
	return slices.Collect(slices.Chunk(l.Retired, PerPart))
}

// Collector puts the parts of one list together. The zero value is ready.
type Collector struct {
	list  List
	next  uint32
	parts uint32
}

// Add takes the next part. It returns the list when it is whole, and ErrInvalid for a part that doesn't follow. Part 0 always
// begins anew: the sender may have started again.
func (c *Collector) Add(highest uint64, rs []Retirement, part, parts uint32) (*List, error) {
	if part == 0 {
		*c = Collector{list: List{Highest: highest}, parts: parts}
	}
	if part != c.next || parts != c.parts || parts == 0 || parts > MaxParts || highest != c.list.Highest || len(rs) > PerPart {
		*c = Collector{}
		return nil, ErrInvalid
	}
	c.list.Retired = append(c.list.Retired, rs...)
	if c.next++; c.next < c.parts {
		return nil, nil //nolint:nilnil // not whole yet
	}
	l := c.list
	*c = Collector{}
	return &l, l.Check()
}

func appendPart(b, p []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(p))), p...) //nolint:gosec // G115: a frame is far smaller
}
