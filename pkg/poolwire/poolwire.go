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
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// Protocol is PoolHello.protocol.
const Protocol = 1

const (
	// NonceSize is the size of PoolWelcome.nonce and of StorePermit.permit.
	NonceSize = 32
	// MaxFrame is the most bytes one frame has, on the wire and after decompression, fields nobody knows included. Both
	// receivers set it before they decode anything (connect.WithReadMaxBytes). A larger frame ends the connection.
	MaxFrame = 512 << 10
	// PerPart is the most retirements one frame holds. That many of the longest ones fit in MaxFrame.
	PerPart = 2000
	// MaxParts and MaxList (List.Size) bound a whole list: what a receiver collects, and what either side keeps for one
	// store.
	MaxParts = 100
	MaxList  = 4 << 20
	// MaxQueue is the most bytes that wait to be sent on one connection. A sender waits then, or ends the connection. It
	// never drops a frame and goes on.
	MaxQueue = 16 << 20

	// The most bytes of the fields that have no fixed size.
	MaxCSR         = 4 << 10
	MaxCertificate = 8 << 10
	MaxTrustBundle = 64 << 10
	MaxGroupConfig = 16 << 10
	MaxVersion     = 64 // PoolHello.version and run
	// maxNumber is the largest number of a sign-in: numbers beyond 2^53 aren't exact in JSON.
	maxNumber = 1<<53 - 1
)

var (
	// ErrInvalid is returned for a list that isn't whole, or names something impossible.
	ErrInvalid = errors.New("poolwire: invalid list")
	// ErrTooMuch is returned for a list over MaxList. None of it may be carried out or counted as heard.
	ErrTooMuch = errors.New("poolwire: the list is too large")
)

// ValidRef reports whether the three have the form of a StoreRef's fields. A frame that names something else is ignored.
func ValidRef(enrolment, workspace, broker string) bool {
	return validID(enrolment, "enr_") && validID(workspace, "wsp_") && validID(broker, "brk_")
}

// ValidWanted reports whether the two have the form of EnrolStore's fields.
func ValidWanted(workspace, app string) bool {
	return validID(workspace, "wsp_") && (app == "" || validID(app, "app_"))
}

// ValidAfter reports whether after has the form of EnrolStore's field: empty, or an enrolment's id. A pool keeps it, so its size has to
// be known.
func ValidAfter(after string) bool { return after == "" || validID(after, "enr_") }

func validID(s, prefix string) bool {
	id, ok := strings.CutPrefix(s, prefix)
	return ok && len(id) == 26 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyz234567") == ""
}

// ValidHello reports whether PoolHello's version and run have their size. Without a run, two copies of one pool that take turns
// look like one.
func ValidHello(version, run string) bool {
	return len(version) <= MaxVersion && run != "" && len(run) <= MaxVersion
}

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

// VerifyOffer reports whether the offer has its form and is signed by its own identity key.
func VerifyOffer(o Offer, sig []byte) bool {
	return ValidRef(o.Enrolment, o.Workspace, o.Broker) && ValidWanted(o.Workspace, o.App) && len(o.CSR) <= MaxCSR &&
		len(o.Sealing) == 32 && len(o.SealingSig) == ed25519.SignatureSize &&
		len(o.Identity) == ed25519.PublicKeySize && ed25519.Verify(o.Identity, OfferMessage(o), sig)
}

// ValidBinding reports whether a StoreBinding's fields are there and not too large.
func ValidBinding(certificate, trustBundle, groupConfig []byte) bool {
	return len(certificate) > 0 && len(certificate) <= MaxCertificate && len(trustBundle) <= MaxTrustBundle &&
		len(groupConfig) <= MaxGroupConfig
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

func (r Retirement) size() int { return len(r.Connection) + len(r.Slot) + 8 }

// Size is what MaxList counts.
func (l List) Size() (n int) {
	for _, r := range l.Retired {
		n += r.size()
	}
	return n
}

// Check returns ErrInvalid for a list with an impossible number or name, or with a slot that is named twice, and ErrTooMuch
// for one over MaxList. A store's own standing may name no number above its highest either: every order raises that.
func (l List) Check() error {
	if l.Highest > maxNumber {
		return ErrInvalid
	}
	if l.Size() > MaxList {
		return ErrTooMuch
	}
	seen := map[[2]string]bool{}
	for _, r := range l.Retired {
		k := [2]string{r.Connection, r.Slot}
		if !brokerlocal.ValidConnectionID(r.Connection) || !brokerlocal.ValidSlot(r.Slot) || brokerlocal.IsAppSlot(r.Slot) || r.UpTo == 0 || r.UpTo > l.Highest || seen[k] {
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

// Collector puts the parts of one list together. The zero value is ready. A receiver has one for each connection, not for each
// store: the parts of a list follow each other, with no other list's between them. So however many stores there are, no more
// than MaxList waits to be whole.
type Collector struct {
	store string
	list  List
	size  int
	next  uint32
	parts uint32
}

// Add takes the next part of the list of a store, named by its enrolment. It returns the list when it is whole, ErrInvalid
// for a part that doesn't follow, and ErrTooMuch as soon as the list is over MaxList. Part 0 always begins anew: the sender
// may have started again, or turned to another store.
func (c *Collector) Add(store string, highest uint64, rs []Retirement, part, parts uint32) (*List, error) {
	if part == 0 {
		*c = Collector{store: store, list: List{Highest: highest}, parts: parts}
	}
	if store != c.store || part != c.next || parts != c.parts || parts == 0 || parts > MaxParts || highest != c.list.Highest || len(rs) > PerPart {
		*c = Collector{}
		return nil, ErrInvalid
	}
	if c.size += (List{Retired: rs}).Size(); c.size > MaxList {
		*c = Collector{}
		return nil, ErrTooMuch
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

// AccessEnding is terminal metadata from a store, scoped to a connection without an account name or credential.
type AccessEnding struct {
	Connection string `json:"connection" cbor:"connection"`
	Service    string `json:"service" cbor:"service"`
	State      string `json:"state" cbor:"state"`
}
