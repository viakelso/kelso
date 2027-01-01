package store

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

var ErrEnding = errors.New("store: ending access before removal")
var keyEnding = []byte("ending")

// Ending stays in the workspace's own store until its keys and files are destroyed.
type Ending struct {
	Until             int64        `cbor:"until"`
	Once              bool         `cbor:"once"`
	WorkspaceDeletion bool         `cbor:"workspace_deletion"`
	Slots             []EndingSlot `cbor:"slots"`
}

// EndingSlot contains no account name or credential material.
type EndingSlot struct {
	Attempts   uint   `cbor:"attempts"`
	Connection string `cbor:"connection"`
	Slot       string `cbor:"slot"`
	Service    string `cbor:"service"`
	State      string `cbor:"state"`
	Tried      bool   `cbor:"tried"`
	Done       bool   `cbor:"done"`
	Next       int64  `cbor:"next"`
}

func (t *Tx) ending() (*Ending, error) {
	b := t.tx.Bucket(bucketMeta).Get(keyEnding)
	if b == nil {
		return nil, nil
	}
	var e Ending
	if err := dcbor.Unmarshal(b, &e); err != nil {
		return nil, ErrCorrupt
	}
	return &e, nil
}

func (t *Tx) putEnding(e *Ending) error {
	b, err := dcbor.Marshal(e)
	if err != nil {
		return err
	}
	if err := t.tx.Bucket(bucketMeta).Put(keyEnding, b); err != nil {
		return err
	}
	t.unsummed = true
	return nil
}

// BeginEnding fixes the first purpose and deadline. Even remove-only orders leave a mark before destroying anything.
func (s *Store) BeginEnding(workspaceDeletion bool, now time.Time, budget time.Duration) (*Ending, error) {
	if budget < 0 {
		return nil, ErrInvalid
	}
	if !s.TakesOrders() {
		return nil, ErrNoOrders
	}
	var out *Ending
	err := s.endingUpdate(true, func(t *Tx) error {
		var err error
		out, err = t.ending()
		if err != nil || out != nil {
			return err
		}
		once := budget == 0
		if once {
			budget = 10 * time.Second
		}
		out = &Ending{Until: now.Add(budget).UnixMilli(), Once: once, WorkspaceDeletion: workspaceDeletion}
		records, err := t.Records()
		if err != nil {
			return err
		}
		for _, rec := range records {
			for _, c := range t.Credentials(rec.ID) {
				if c.Kind == KindApp {
					continue
				}
				slot := EndingSlot{Connection: rec.ID, Slot: c.Slot, Service: rec.Connector, State: "not_ended", Done: true}
				if workspaceDeletion && rec.Connector == "github" && c.Kind == KindOAuth2 {
					slot.State = "not_known"
					slot.Done = false
				}
				out.Slots = append(out.Slots, slot)
			}
		}
		return t.putEnding(out)
	})
	if err == nil {
		s.ending.Store(true)
	}
	return out, err
}

// EndingState is available while ordinary reads, writes and catch-up are fenced.
func (s *Store) EndingState() (*Ending, error) {
	var out *Ending
	err := s.endingView(true, func(t *Tx) error { var err error; out, err = t.ending(); return err })
	return out, err
}

// EndingCredential opens only a slot already named by the removal mark.
func (s *Store) EndingCredential(ctx context.Context, index int) (Credential, error) {
	var row credRow
	err := s.endingView(true, func(t *Tx) error {
		e, err := t.ending()
		if err != nil {
			return err
		}
		if e == nil || index < 0 || index >= len(e.Slots) || !e.WorkspaceDeletion {
			return ErrInvalid
		}
		slot := e.Slots[index]
		var ok bool
		row, ok, err = t.credRow(slot.Connection, slot.Slot)
		if err == nil && !ok {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return Credential{}, err
	}
	return s.open(ctx, row)
}

// EndingAttempt is committed before the request can leave. A zero-budget crash therefore cannot start another attempt.
func (s *Store) EndingAttempt(index int, now time.Time) error {
	return s.endingUpdate(true, func(t *Tx) error {
		e, err := t.ending()
		if err != nil {
			return err
		}
		if e == nil || index < 0 || index >= len(e.Slots) || e.Slots[index].Done || now.UnixMilli() >= e.Until {
			return ErrEnding
		}
		slot := &e.Slots[index]
		slot.Attempts++
		slot.Tried = true
		slot.State = "not_known"
		if e.Once {
			slot.Done = true
		}
		return t.putEnding(e)
	})
}

func (s *Store) EndingResult(index int, state string, done bool, next time.Time) error {
	if state != "ended" && state != "not_ended" && state != "not_known" {
		return ErrInvalid
	}
	return s.endingUpdate(true, func(t *Tx) error {
		e, err := t.ending()
		if err != nil {
			return err
		}
		if e == nil || index < 0 || index >= len(e.Slots) {
			return ErrInvalid
		}
		slot := &e.Slots[index]
		slot.State = state
		slot.Done = done || e.Once
		slot.Next = next.UnixMilli()
		return t.putEnding(e)
	})
}

// EndingRecord provides the original fence for this slot's ending, without lifting the store's fence.
func (s *Store) EndingRecord(index int) (brokerlocal.ConnectionRecord, error) {
	var rec brokerlocal.ConnectionRecord
	err := s.endingView(true, func(t *Tx) error {
		e, err := t.ending()
		if err != nil {
			return err
		}
		if e == nil || index < 0 || index >= len(e.Slots) {
			return ErrInvalid
		}
		var ok bool
		rec, ok, err = t.Record(e.Slots[index].Connection)
		if err == nil && !ok {
			return ErrNotFound
		}
		return err
	})
	return rec, err
}
