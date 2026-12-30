package outbound

// CachedSecrets returns the cached secret values of a connection's slot themselves, not copies (tests only).
func (o *Outbound) CachedSecrets(con, slot string) [][]byte {
	o.secrets.mu.Lock()
	defer o.secrets.mu.Unlock()
	if cs := o.secrets.slots[con+"\x00"+slot]; cs != nil {
		return cs.vals
	}
	return nil
}
