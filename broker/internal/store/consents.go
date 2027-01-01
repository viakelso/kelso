package store

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

// This file is whose OAuth app made a credential, and for whom a person agreed to it (docs/design/40).
//
// App and consents are sealed with the credential and go with it. That a consent was withdrawn is kept beside it, in a row
// of the connection's slot, so that it outlives the credential: without it the empty list of a replaced credential would
// look like one from before there were consents.

var bucketConsents = []byte("consents")

// keyConsent counts the consents of an ordinary store, whose sign-ins have no generation.
var keyConsent = []byte("consent")

// maxConsents bounds the list of one credential.
const maxConsents = 64

// App is the OAuth app that made a credential, as the service or the broker's own sign-in named it, never as somebody typed
// it.
type App struct {
	Client string `cbor:"client"`       // the client id the service accepted from the broker
	ID     string `cbor:"id,omitempty"` // the service's own id of the app, where its answer names it (Slack)
}

// Kinds of a Consumer.
const (
	ConsumerWorkspace = "workspace" // kelso itself and the programs of the workspace's people
	ConsumerProduct   = "product"   // one product of the host's list
)

// Consumer is who uses a connection. The zero value is one that isn't known.
type Consumer struct {
	Kind string `cbor:"kind"`
	ID   string `cbor:"id,omitempty"` // the product's id
}

// Workspace is the workspace as a consumer.
var Workspace = Consumer{Kind: ConsumerWorkspace}

// Unlisted is an app that the host's list doesn't name. Nobody knows whose it is, so no consent is recorded for it, but it is
// nobody that has one.
var Unlisted = Consumer{Kind: "unlisted"}

// Known reports whether it says who.
func (c Consumer) Known() bool { return c != Consumer{} && c != Unlisted }

func (c Consumer) valid() bool {
	return c == Workspace || c.Kind == ConsumerProduct && c.ID != "" && len(c.ID) <= 128 && !strings.ContainsRune(c.ID, 0)
}

// Consent is what a person agreed to for one consumer, when a sign-in ended.
type Consent struct {
	Consumer Consumer `cbor:"consumer"`
	App      App      `cbor:"app"`
	Account  string   `cbor:"account"` // as the broker verified it, "" if the slot's sign-in names none
	// Scopes are those asked for this consumer that were granted. NoScopes tells none from not known (brokerlocal.ScopesOf).
	Scopes   []string `cbor:"scopes"`
	NoScopes bool     `cbor:"no_scopes,omitempty"`
	At       int64    `cbor:"at"` // unix ms
	// Generation is the consent's number (NewConsent). In a pool's store it is the sign-in's.
	Generation uint64 `cbor:"gen"`
}

// ConsentState is a consent and whether it holds.
type ConsentState struct {
	Consent
	Withdrawn bool
	Earlier   bool // not one of the credential's own: all it says is that the consumer withdrew
}

// consentRow is what stays of a consumer's withdrawn consents (dCBOR). A consumer whose consents were never withdrawn has
// none.
type consentRow struct {
	V         uint     `cbor:"v"`
	Con       string   `cbor:"con"`
	Slot      string   `cbor:"slot"`
	Consumer  Consumer `cbor:"consumer"`
	Withdrawn uint64   `cbor:"withdrawn"` // all up to this one
	Newest    uint64   `cbor:"newest"`    // the newest one stored since
}

func consentKey(con, slot string, c Consumer) []byte {
	return []byte(con + "\x00" + slot + "\x00" + c.Kind + "\x00" + c.ID)
}

// consentCount is the key of the number that consents are counted with.
func (s *Store) consentCount() []byte {
	if s.managed {
		return keyGiven
	}
	return keyConsent
}

// putConsentCount keeps that number. Only a pool's store has a checksum over its numbers (putNumber).
func (t *Tx) putConsentCount(n uint64) error {
	if t.s.managed {
		return t.putNumber(keyGiven, n)
	}
	return t.tx.Bucket(bucketMeta).Put(keyConsent, binary.BigEndian.AppendUint64(nil, n))
}

// NewConsent gives a consent its number, when its sign-in begins. It never gives one twice.
func (s *Store) NewConsent() (uint64, error) {
	if s.managed {
		return s.NewGeneration()
	}
	var n uint64
	err := s.Update(func(t *Tx) error {
		if n = t.number(keyConsent) + 1; n > MaxGeneration {
			return fmt.Errorf("%w: no consent number left", ErrInvalid)
		}
		return t.putConsentCount(n)
	})
	return n, err
}

func validConsents(c Credential) error {
	if c.Kind == KindToken && len(c.Consents) != 0 {
		// A staged product entry records consent without an OAuth app. Ordinary pasted credentials keep their existing form.
		if c.App != nil || c.Generation == 0 || c.Identity == nil || c.Identity.ID == "" || len(c.Consents) != 1 {
			return fmt.Errorf("%w: token consent", ErrInvalid)
		}
		e := c.Consents[0]
		if !e.Consumer.valid() || e.Consumer.Kind != ConsumerProduct || e.Generation != c.Generation || e.App != (App{}) || e.Account != c.Identity.ID {
			return fmt.Errorf("%w: token consent binding", ErrInvalid)
		}
		return nil
	}
	if c.App != nil && (c.App.Client == "" || c.Kind != KindOAuth2) || len(c.Consents) > maxConsents || len(c.Consents) > 0 && c.App == nil {
		return fmt.Errorf("%w: app", ErrInvalid)
	}
	for i, e := range c.Consents {
		if !e.Consumer.valid() || e.Generation == 0 || e.App.Client == "" ||
			slices.ContainsFunc(c.Consents[:i], func(o Consent) bool { return o.Consumer == e.Consumer }) {
			return fmt.Errorf("%w: consent", ErrInvalid)
		}
	}
	return nil
}

func (t *Tx) consentRow(con, slot string, c Consumer) (consentRow, bool, error) {
	r := consentRow{V: 1, Con: con, Slot: slot, Consumer: c}
	v := t.tx.Bucket(bucketConsents).Get(consentKey(con, slot, c))
	if v == nil {
		return r, false, nil
	}
	if err := dcbor.Unmarshal(v, &r); err != nil || r.V != 1 || r.Con != con || r.Slot != slot || r.Consumer != c {
		return r, false, fmt.Errorf("%w: consent row", ErrCorrupt)
	}
	return r, true, nil
}

func (t *Tx) putConsentRow(r consentRow) error {
	b, err := dcbor.Marshal(r)
	if err != nil {
		return err
	}
	t.unsummed = t.unsummed || t.s.managed
	return t.tx.Bucket(bucketConsents).Put(consentKey(r.Con, r.Slot, r.Consumer), b)
}

// checkConsents returns ErrCorrupt unless every row has its form and no number above the newest given one.
func (t *Tx) checkConsents(given uint64) error {
	return t.tx.Bucket(bucketConsents).ForEach(func(k, _ []byte) error {
		p := strings.SplitN(string(k), "\x00", 4)
		if len(p) != 4 {
			return fmt.Errorf("%w: consent row", ErrCorrupt)
		}
		r, _, err := t.consentRow(p[0], p[1], Consumer{Kind: p[2], ID: p[3]})
		if err != nil {
			return err
		}
		if r.Withdrawn == 0 || r.Withdrawn > given || r.Newest > given {
			return fmt.Errorf("%w: the highest number is lower than a consent's", ErrCorrupt)
		}
		return nil
	})
}

// noteConsents ends the withdrawal of each consumer that agreed again.
func (t *Tx) noteConsents(con, slot string, of []Consent) error {
	for _, e := range of {
		if err := t.NoteConsent(con, slot, e.Consumer, e.Generation); err != nil {
			return err
		}
	}
	return nil
}

// NoteConsent ends the withdrawal of a consumer that agreed again with consent n, if that one is newer.
func (t *Tx) NoteConsent(con, slot string, c Consumer, n uint64) error {
	if n > t.number(t.s.consentCount()) {
		return fmt.Errorf("%w: a consent this store didn't give a number", ErrInvalid)
	}
	r, ok, err := t.consentRow(con, slot, c)
	if err != nil || !ok || n <= r.Newest {
		return err
	}
	r.Newest = n
	return t.putConsentRow(r)
}

// WithdrawConsent withdraws the consumer's consents up to a number, whether the credential that holds them is there or not.
// Only a consent with a higher one ends that. It may be repeated, and after a restore it must be: the restored file doesn't
// know of it, and may have given lower numbers than the newer one, so none up to this one is given again.
func (t *Tx) WithdrawConsent(con, slot string, c Consumer, upTo uint64) error {
	given := t.number(t.s.consentCount())
	if con == "" || slot == "" || strings.ContainsRune(con+slot, 0) || !c.valid() || upTo == 0 || upTo > MaxGeneration || upTo > given+maxAhead {
		return fmt.Errorf("%w: connection, slot, consumer or number", ErrInvalid)
	}
	if upTo > given {
		if err := t.putConsentCount(upTo); err != nil {
			return err
		}
	}
	if _, known, err := t.Record(con); err != nil || !known {
		return err // the id is never used again
	}
	r, _, err := t.consentRow(con, slot, c)
	if err != nil {
		return err
	}
	r.Withdrawn = max(r.Withdrawn, upTo)
	return t.putConsentRow(r)
}

// Consents returns the consents of a slot: those of its credential (Credential.Consents), and as withdrawn also the
// consumers that withdrew and have none there. None at all means that nobody ever agreed, as for a credential from before
// there were consents.
func (t *Tx) Consents(con, slot string, of []Consent) ([]ConsentState, error) {
	var out []ConsentState
	for _, e := range of {
		r, _, err := t.consentRow(con, slot, e.Consumer)
		if err != nil {
			return nil, err
		}
		out = append(out, ConsentState{Consent: e, Withdrawn: e.Generation <= r.Withdrawn})
	}
	for _, c := range t.Withdrew(con, slot) {
		r, _, err := t.consentRow(con, slot, c)
		if err != nil {
			return nil, err
		}
		if r.Newest <= r.Withdrawn && !slices.ContainsFunc(of, func(e Consent) bool { return e.Consumer == r.Consumer }) {
			out = append(out, ConsentState{Consent: Consent{Consumer: r.Consumer, Generation: r.Withdrawn}, Withdrawn: true, Earlier: true})
		}
	}
	return out, nil
}

// ConsentsGiven is the newest number a consent of this store was given, 0 before the first.
func (t *Tx) ConsentsGiven() uint64 { return t.number(t.s.consentCount()) }

// ConsentSlots returns the slots of a connection in which a consumer ever withdrew, sorted, whether they have a credential or not.
func (t *Tx) ConsentSlots(con string) []string {
	var out []string
	p := con + "\x00"
	cur := t.tx.Bucket(bucketConsents).Cursor()
	for k, _ := cur.Seek([]byte(p)); k != nil && strings.HasPrefix(string(k), p); k, _ = cur.Next() {
		slot, _, _ := strings.Cut(string(k[len(p):]), "\x00")
		out = append(out, slot)
	}
	return slices.Compact(out)
}

// Withdrew returns the consumers that ever withdrew their consent in a slot, also those that agreed again since.
func (t *Tx) Withdrew(con, slot string) []Consumer {
	var out []Consumer
	p := con + "\x00" + slot + "\x00"
	cur := t.tx.Bucket(bucketConsents).Cursor()
	for k, _ := cur.Seek([]byte(p)); k != nil && strings.HasPrefix(string(k), p); k, _ = cur.Next() {
		kind, id, _ := strings.Cut(string(k[len(p):]), "\x00")
		out = append(out, Consumer{Kind: kind, ID: id})
	}
	return out
}

// deleteConsents forgets the withdrawals of a connection that is deleted: its id is never used again.
func (t *Tx) deleteConsents(con string) error {
	var keys [][]byte // first, because deleting moves the cursor
	cur := t.tx.Bucket(bucketConsents).Cursor()
	for k, _ := cur.Seek([]byte(con + "\x00")); k != nil && strings.HasPrefix(string(k), con+"\x00"); k, _ = cur.Next() {
		keys = append(keys, slices.Clone(k))
	}
	for _, k := range keys {
		t.unsummed = t.unsummed || t.s.managed
		if err := t.tx.Bucket(bucketConsents).Delete(k); err != nil {
			return err
		}
	}
	return nil
}
