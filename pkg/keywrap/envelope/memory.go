package envelope

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// Memory is a Store in memory, for tests and tools that hold no data. It is safe for concurrent use.
type Memory struct {
	mu   sync.Mutex
	rows []Material
}

var _ Store = (*Memory)(nil)

// NewMemory returns an empty Memory store.
func NewMemory() *Memory { return &Memory{} }

func clone(m Material) Material {
	m.Wrapped = slices.Clone(m.Wrapped)
	return m
}

// Insert implements Store.
func (s *Memory) Insert(_ context.Context, m Material) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.rows {
		if x.Workspace == m.Workspace && x.State != StateActive {
			return fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, m.Workspace)
		}
	}
	for _, x := range s.rows {
		if x.Workspace == m.Workspace && x.Purpose == m.Purpose && x.Version == m.Version {
			return ErrExists
		}
	}
	s.rows = append(s.rows, clone(m))
	return nil
}

// Get implements Store.
func (s *Memory) Get(_ context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, v uint32) (Material, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.rows {
		if x.Workspace == wsp && x.Purpose == p && x.Version == v {
			return clone(x), nil
		}
	}
	return Material{}, fmt.Errorf("%w: workspace %s %s v%d", keywrap.ErrNotFound, wsp, p, v)
}

// Latest implements Store.
func (s *Memory) Latest(_ context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (Material, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out *Material
	for i, x := range s.rows {
		if x.Workspace == wsp && x.Purpose == p && (out == nil || x.Version > out.Version) {
			out = &s.rows[i]
		}
	}
	if out == nil {
		return Material{}, fmt.Errorf("%w: workspace %s %s", keywrap.ErrNotFound, wsp, p)
	}
	return clone(*out), nil
}

// List implements Store.
func (s *Memory) List(_ context.Context, wsp keywrap.WorkspaceID) ([]Material, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Material
	for _, x := range s.rows {
		if x.Workspace == wsp {
			out = append(out, clone(x))
		}
	}
	return out, nil
}

// Rewrap implements Store.
func (s *Memory) Rewrap(_ context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, v uint32, from rootkey.Ref, wrapped []byte, to rootkey.Ref) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.rows {
		if x.Workspace == wsp && x.Purpose == p && x.Version == v {
			if x.Root != from || x.Wrapped == nil {
				return false, nil
			}
			s.rows[i].Wrapped, s.rows[i].Root = slices.Clone(wrapped), to
			return true, nil
		}
	}
	return false, nil
}

// Disable implements Store.
func (s *Memory) Disable(_ context.Context, wsp keywrap.WorkspaceID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.rows {
		if x.Workspace == wsp && x.State == StateActive {
			s.rows[i].State = StateDisabled
		}
	}
	return nil
}

// Destroy implements Store.
func (s *Memory) Destroy(_ context.Context, wsp keywrap.WorkspaceID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.rows {
		if x.Workspace == wsp {
			s.rows[i].State, s.rows[i].Wrapped = StateDestroyed, nil
		}
	}
	return nil
}

// Put overwrites a stored row as is, for tests that tamper with the store the way a database attacker could.
func (s *Memory) Put(m Material) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.rows {
		if x.Workspace == m.Workspace && x.Purpose == m.Purpose && x.Version == m.Version {
			s.rows[i] = clone(m)
			return
		}
	}
	s.rows = append(s.rows, clone(m))
}
