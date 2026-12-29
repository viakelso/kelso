package contentcfg

import (
	"context"
	"sync"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/taint"
)

// TaintSettings is the taint.SettingsSource from the active policy (10 Source trust, Modes): the document's trust and
// modes sections compiled with taint.Compile, cached per workspace and policy version. A workspace without an active
// policy gets taint's defaults (nobody trusted, audit for injection screening, taint on); a policy that can't be loaded
// or whose sections don't compile is an error, which fails the screening closed (nobody trusted, enforce).
type TaintSettings struct {
	policies Source
	mu       sync.Mutex
	cache    map[settingsKey]*taint.Settings
}

type settingsKey struct {
	wsp  core.WorkspaceID
	hash [32]byte
}

var _ taint.SettingsSource = (*TaintSettings)(nil)

// NewTaintSettings returns the settings source; without policies every call fails (closed).
func NewTaintSettings(policies Source) *TaintSettings {
	return &TaintSettings{policies: policies, cache: map[settingsKey]*taint.Settings{}}
}

// Settings implements taint.SettingsSource.
func (s *TaintSettings) Settings(ctx context.Context, wsp core.WorkspaceID) (*taint.Settings, error) {
	if s.policies == nil {
		return nil, errNoSource
	}
	p, err := s.policies.ActivePolicy(ctx, wsp)
	switch {
	case kelso.CodeOf(err) == problem.NotFound:
		return nil, nil
	case err != nil:
		return nil, err
	}
	k := settingsKey{wsp: wsp, hash: p.Hash()}
	s.mu.Lock()
	st, ok := s.cache[k]
	s.mu.Unlock()
	if ok {
		return st, nil
	}
	var tr policy.Trust
	var md policy.Modes
	if t := p.Trust(); t != nil {
		tr = *t
	}
	if m := p.Modes(); m != nil {
		md = *m
	}
	if st, err = taint.Compile(tr, md); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "taint settings")
	}
	s.mu.Lock()
	if len(s.cache) >= maxCached {
		clear(s.cache)
	}
	s.cache[k] = st
	s.mu.Unlock()
	return st, nil
}
