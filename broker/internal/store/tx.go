package store

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// Tx is a transaction over the store. It is valid only inside the View or Update callback that received it; values
// it returns are copies and stay valid afterwards.
type Tx struct {
	tx *bolt.Tx
	s  *Store
}

// Writable reports whether the transaction may write.
func (t *Tx) Writable() bool { return t.tx.Writable() }

// OnCommit registers fn to run after the transaction commits (never if it rolls back).
func (t *Tx) OnCommit(fn func()) { t.tx.OnCommit(fn) }

// Record returns the connection record with id.
func (t *Tx) Record(id string) (brokerlocal.ConnectionRecord, bool, error) {
	v := t.tx.Bucket(bucketRecords).Get([]byte(id))
	if v == nil {
		return brokerlocal.ConnectionRecord{}, false, nil
	}
	r, err := brokerlocal.DecodeRecord(v)
	if err != nil {
		return brokerlocal.ConnectionRecord{}, false, fmt.Errorf("%w: connection record", ErrCorrupt)
	}
	return r, true, nil
}

// Records returns every connection record, sorted by id.
func (t *Tx) Records() ([]brokerlocal.ConnectionRecord, error) {
	var out []brokerlocal.ConnectionRecord
	err := t.tx.Bucket(bucketRecords).ForEach(func(_, v []byte) error {
		r, err := brokerlocal.DecodeRecord(v)
		if err != nil {
			return fmt.Errorf("%w: connection record", ErrCorrupt)
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

// PutRecord validates and stores a connection record and marks its id as used for good.
func (t *Tx) PutRecord(r brokerlocal.ConnectionRecord) error {
	if err := brokerlocal.ValidateRecord(r); err != nil {
		return err
	}
	b, err := brokerlocal.Marshal(r)
	if err != nil {
		return err
	}
	if err := t.tx.Bucket(bucketIDs).Put([]byte(r.ID), []byte{1}); err != nil {
		return err
	}
	return t.tx.Bucket(bucketRecords).Put([]byte(r.ID), b)
}

// IDUsed reports whether a connection id exists or existed (06 Who can change it: ids are never reused).
func (t *Tx) IDUsed(id string) bool {
	return t.tx.Bucket(bucketIDs).Get([]byte(id)) != nil
}

// DeleteRecord removes a connection record, every credential of the connection and its account index entries. The
// id stays used.
func (t *Tx) DeleteRecord(id string) error {
	_, ok, err := t.Record(id)
	if err != nil || !ok {
		return err
	}
	if err := t.UnindexConnection(id); err != nil {
		return err
	}
	for _, m := range t.Credentials(id) {
		if _, err := t.DeleteCredential(id, m.Slot); err != nil {
			return err
		}
	}
	return t.tx.Bucket(bucketRecords).Delete([]byte(id))
}

// Settings returns the broker settings, if set.
func (t *Tx) Settings() (brokerlocal.BrokerSettings, bool, error) {
	v := t.tx.Bucket(bucketSettings).Get(keySettings)
	if v == nil {
		return brokerlocal.BrokerSettings{}, false, nil
	}
	st, err := brokerlocal.DecodeSettings(v)
	if err != nil {
		return brokerlocal.BrokerSettings{}, false, fmt.Errorf("%w: broker settings", ErrCorrupt)
	}
	return st, true, nil
}

// PutSettings validates and stores the broker settings.
func (t *Tx) PutSettings(st brokerlocal.BrokerSettings) error {
	if err := brokerlocal.ValidateSettings(st); err != nil {
		return err
	}
	b, err := brokerlocal.Marshal(st)
	if err != nil {
		return err
	}
	return t.tx.Bucket(bucketSettings).Put(keySettings, b)
}

// accountKey is connector ‖ 0 ‖ account ‖ 0 ‖ connection for a connector whose fence takes no config, and
// connector ‖ "@" ‖ instance ‖ 0 ‖ account ‖ 0 ‖ connection for one whose fence takes config (a self-managed host):
// account ids of separate instances are separate numbering spaces (user 1 of one GitLab instance is not user 1 of
// another), so the index is scoped by (connector, instance, account) (06 Account pin and the account index). The
// config-less form has no instance part, so indexes written without instances stay valid. Connector ids never contain
// "@" (^[a-z][a-z0-9_]*$); connector ids, instances, account ids and connection ids never contain NUL (account ids come
// from JSON strings; IndexAccount refuses NUL).
func accountPrefix(connector, instance, account string) []byte {
	if instance != "" {
		connector += "@" + instance
	}
	return []byte(connector + "\x00" + account + "\x00")
}

// FenceInstance is the instance key of a resolved fence: host[:port] of the default slot's first entry (the first
// non-empty slot in name order when there is no default), lower case; "" for an empty fence. The broker's state
// takes the fence from the connection's config through the manifest (manifest.ResolveFence), never from the stored
// record's fence, which the gateway may narrow.
func FenceInstance(fence map[string][]brokerlocal.FenceEntry) string {
	entries := fence["default"]
	if len(entries) == 0 {
		slots := make([]string, 0, len(fence))
		for s := range fence {
			slots = append(slots, s)
		}
		slices.Sort(slots)
		for _, s := range slots {
			if len(fence[s]) > 0 {
				entries = fence[s]
				break
			}
		}
	}
	if len(entries) == 0 {
		return ""
	}
	h := strings.ToLower(entries[0].Host)
	if entries[0].Port != nil {
		h += ":" + strconv.FormatUint(uint64(*entries[0].Port), 10)
	}
	return h
}

// AccountHolders returns the connections that pinned (connector, account) on a connector without config, sorted
// (06 Account pin and the account index). It is AccountHoldersAt with no instance.
func (t *Tx) AccountHolders(connector, account string) []string {
	return t.AccountHoldersAt(connector, "", account)
}

// AccountHoldersAt returns the connections that pinned (connector, instance, account), sorted; instance is "" for a
// connector whose fence takes no config, and FenceInstance of the fence its config resolves to otherwise.
func (t *Tx) AccountHoldersAt(connector, instance, account string) []string {
	p := accountPrefix(connector, instance, account)
	var out []string
	c := t.tx.Bucket(bucketAccounts).Cursor()
	for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
		out = append(out, string(k[len(p):]))
	}
	return out
}

// IndexAccount records that connection con pinned (connector, account), on a connector without config.
func (t *Tx) IndexAccount(connector, account, con string) error {
	return t.IndexAccountAt(connector, "", account, con)
}

// IndexAccountAt records that connection con pinned (connector, instance, account).
func (t *Tx) IndexAccountAt(connector, instance, account, con string) error {
	if connector == "" || account == "" || con == "" || strings.ContainsAny(connector+instance, "@") ||
		bytes.IndexByte([]byte(connector+instance+account+con), 0) >= 0 {
		return fmt.Errorf("%w: account index key", ErrInvalid)
	}
	return t.tx.Bucket(bucketAccounts).Put(append(accountPrefix(connector, instance, account), con...), []byte{1})
}

// UnindexAccount removes the index entry of con for (connector, account), on a connector without config.
func (t *Tx) UnindexAccount(connector, account, con string) error {
	return t.UnindexAccountAt(connector, "", account, con)
}

// UnindexAccountAt removes the index entry of con for (connector, instance, account).
func (t *Tx) UnindexAccountAt(connector, instance, account, con string) error {
	return t.tx.Bucket(bucketAccounts).Delete(append(accountPrefix(connector, instance, account), con...))
}

// UnindexConnection removes every account index entry of connection con, whatever its connector, instance and
// account: deleting a connection leaves no entry behind, even one a past instance or account left.
func (t *Tx) UnindexConnection(con string) error {
	if con == "" {
		return nil
	}
	b := t.tx.Bucket(bucketAccounts)
	var stale [][]byte
	suffix := []byte("\x00" + con)
	c := b.Cursor()
	for k, _ := c.First(); k != nil; k, _ = c.Next() {
		if bytes.HasSuffix(k, suffix) {
			stale = append(stale, bytes.Clone(k))
		}
	}
	for _, k := range stale {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// Meta returns a copy of a metadata value (trust bundle, keyset, …), or nil.
func (t *Tx) Meta(key string) []byte {
	return bytes.Clone(t.tx.Bucket(bucketMeta).Get([]byte("x/" + key)))
}

// PutMeta stores a metadata value.
func (t *Tx) PutMeta(key string, val []byte) error {
	if key == "" {
		return fmt.Errorf("%w: empty meta key", ErrInvalid)
	}
	return t.tx.Bucket(bucketMeta).Put([]byte("x/"+key), val)
}

// Log names an append-only log in the store.
type Log string

// The broker's logs.
const (
	ChangeLog  Log = "changes"
	ReceiptLog Log = "receipts"
)

func seqKey(seq uint64) []byte { return binary.BigEndian.AppendUint64(nil, seq) }

func (t *Tx) logBucket(l Log, create bool) (*bolt.Bucket, error) {
	logs := t.tx.Bucket(bucketLogs)
	if b := logs.Bucket([]byte(l)); b != nil || !create {
		return b, nil
	}
	return logs.CreateBucket([]byte(l))
}

// Append adds an entry to the log and returns its sequence number. Numbers start at 1 and never repeat, even after
// Truncate. encode receives the number, so an entry can carry its own sequence number (hash chains do).
func (t *Tx) Append(l Log, encode func(seq uint64) ([]byte, error)) (uint64, error) {
	b, err := t.logBucket(l, true)
	if err != nil {
		return 0, err
	}
	seq, err := b.NextSequence()
	if err != nil {
		return 0, err
	}
	val, err := encode(seq)
	if err != nil {
		return 0, err
	}
	return seq, b.Put(seqKey(seq), val)
}

// Last returns the newest entry of the log.
func (t *Tx) Last(l Log) (uint64, []byte, bool) {
	b, _ := t.logBucket(l, false)
	if b == nil {
		return 0, nil, false
	}
	k, v := b.Cursor().Last()
	if k == nil {
		return 0, nil, false
	}
	return binary.BigEndian.Uint64(k), bytes.Clone(v), true
}

// Entries calls fn for every entry with seq ≥ from, in order, until fn returns an error.
func (t *Tx) Entries(l Log, from uint64, fn func(seq uint64, val []byte) error) error {
	b, _ := t.logBucket(l, false)
	if b == nil {
		return nil
	}
	c := b.Cursor()
	for k, v := c.Seek(seqKey(from)); k != nil; k, v = c.Next() {
		if err := fn(binary.BigEndian.Uint64(k), bytes.Clone(v)); err != nil {
			return err
		}
	}
	return nil
}

// Truncate removes every entry with seq < before and returns how many it removed.
func (t *Tx) Truncate(l Log, before uint64) (int, error) {
	b, _ := t.logBucket(l, false)
	if b == nil {
		return 0, nil
	}
	var keys [][]byte
	c := b.Cursor()
	for k, _ := c.First(); k != nil && binary.BigEndian.Uint64(k) < before; k, _ = c.Next() {
		keys = append(keys, slices.Clone(k))
	}
	for _, k := range keys {
		if err := b.Delete(k); err != nil {
			return 0, err
		}
	}
	return len(keys), nil
}

// LogSize returns the number of entries and their total size in bytes.
func (t *Tx) LogSize(l Log) (n int, size int64) {
	b, _ := t.logBucket(l, false)
	if b == nil {
		return 0, 0
	}
	_ = b.ForEach(func(_, v []byte) error {
		n++
		size += int64(len(v))
		return nil
	})
	return n, size
}
