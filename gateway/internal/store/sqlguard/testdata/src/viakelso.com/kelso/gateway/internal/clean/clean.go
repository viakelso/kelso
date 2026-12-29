package clean

import "viakelso.com/kelso/gateway/internal/store"

func Good(s *store.Store) error {
	return s.WithWorkspace("wsp_x", func(q *store.Queries) error { return q.GetUser() })
}
