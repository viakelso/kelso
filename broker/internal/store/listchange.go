package store

// ListChange is a numbered change of the list that a pool's host keeps for all its stores. Each store writes it into its own
// change log.
type ListChange struct {
	Number     uint64
	Prev, Next []byte // digests of the lists (brokerlocal.HostListDigest)
}
