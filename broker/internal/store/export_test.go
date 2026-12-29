package store

// RawCredential returns the stored bytes of a credential row (tests only).
func (t *Tx) RawCredential(con, slot string) []byte {
	return append([]byte(nil), t.tx.Bucket(bucketCreds).Get(credKey(con, slot))...)
}

// PutRawCredential stores raw bytes as a credential row (tests only: moving and tampering).
func (t *Tx) PutRawCredential(con, slot string, raw []byte) error {
	return t.tx.Bucket(bucketCreds).Put(credKey(con, slot), raw)
}

// CutTail removes every entry with seq > after (tests only: an attacker cutting the log's tail).
func CutTail(tx *Tx, l Log, after uint64) error {
	b, err := tx.logBucket(l, false)
	if err != nil || b == nil {
		return err
	}
	var keys [][]byte
	c := b.Cursor()
	for k, _ := c.Seek(seqKey(after + 1)); k != nil; k, _ = c.Next() {
		keys = append(keys, append([]byte(nil), k...))
	}
	for _, k := range keys {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// PutEntry overwrites one log entry (tests only: tampering).
func PutEntry(tx *Tx, l Log, seq uint64, v []byte) error {
	b, err := tx.logBucket(l, true)
	if err != nil {
		return err
	}
	return b.Put(seqKey(seq), v)
}
