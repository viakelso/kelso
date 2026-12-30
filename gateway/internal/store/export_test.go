package store

// Unscoped returns queries on the pool without WithWorkspace: what code that bypassed WithWorkspace would see. Tests only.
func (s *Store) Unscoped() *Queries { return New(s.pool.p) }
