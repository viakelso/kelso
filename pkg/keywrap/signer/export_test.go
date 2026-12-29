package signer

// CachedPublicKeys is how many public keys r holds (tests).
func (r *Remote) CachedPublicKeys() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pubs)
}
