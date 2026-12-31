package fakes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"

	"go.yaml.in/yaml/v3"
)

var _ core.PolicyStore = (*PolicyStore)(nil)

// PolicyStore keeps versions in memory without parsing them: any non-empty source is a valid document. Widening decides
// whether activating a version needs step-up (nil: never). The real store is policy.Store.
type PolicyStore struct {
	// CheckErr is what CheckConnection returns; Checked records the connections it was asked about.
	CheckErr error
	Checked  []core.ConnectionRef
	// DefaultLocks records the default locks EnsureConnection was given, by label.
	DefaultLocks map[string][]core.DefaultLock
	Widening     func(prevSource, nextSource string) bool
	// TestResult is returned by Test.
	TestResult core.PolicyTestResult
	// CheckResult is returned by Check (a valid draft with no findings when zero); Drafted is returned by DraftRule
	// (the source with a comment naming the rule when zero).
	CheckResult core.PolicyCheck
	Drafted     *core.PolicyDraft
	// Covered lists the op ids Coverage reports as covered (by rule "fake-<op>"); every other op needs a rule.
	// CoverageAsked records the connection labels Coverage was asked about.
	Covered       map[string]bool
	CoverageAsked []string
	// RenameRefused, when set, is RenameConnection's error before anything runs; RenameFailAfter fails its
	// transaction after the caller's part ran; Renamed lists the renames ("from->to"). Tx runs RenameConnection's
	// transaction (store.WithWorkspace) and, when set, logs each Activate for the setup mode, as the real store does.
	RenameRefused   error
	RenameFailAfter error
	Renamed         []string
	Tx              func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

	mu       sync.Mutex
	versions map[core.WorkspaceID][]core.PolicyVersion
	active   map[core.WorkspaceID]int
}

func (s *PolicyStore) init() {
	if s.versions == nil {
		s.versions = map[core.WorkspaceID][]core.PolicyVersion{}
		s.active = map[core.WorkspaceID]int{}
	}
}

func (s *PolicyStore) view(wsp core.WorkspaceID, v core.PolicyVersion) core.PolicyVersion {
	v.Active = s.active[wsp] == v.Version
	if s.Widening != nil && !v.Active {
		prev := ""
		if a := s.active[wsp]; a > 0 {
			prev = s.versions[wsp][a-1].Source
		}
		v.Widening = s.Widening(prev, v.Source)
	}
	return v
}

// List implements core.PolicyStore.
func (s *PolicyStore) List(_ context.Context, wsp core.WorkspaceID, limit int, cursor string) (core.PolicyVersionPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	limit = min(max(limit, 1), 100)
	before := len(s.versions[wsp]) + 1
	if cursor != "" {
		n, err := strconv.Atoi(cursor)
		if err != nil || n < 1 {
			return core.PolicyVersionPage{}, kelso.New(problem.CursorInvalid, "cursor")
		}
		before = n
	}
	page := core.PolicyVersionPage{Items: []core.PolicyVersion{}}
	for v := before - 1; v >= 1 && len(page.Items) < limit; v-- {
		page.Items = append(page.Items, s.view(wsp, s.versions[wsp][v-1]))
	}
	if n := len(page.Items); n == limit && page.Items[n-1].Version > 1 {
		page.Next = strconv.Itoa(page.Items[n-1].Version)
	}
	return page, nil
}

// Create implements core.PolicyStore.
func (s *PolicyStore) Create(_ context.Context, wsp core.WorkspaceID, author core.PrincipalID, source string) (core.PolicyVersion, error) {
	if source == "" {
		return core.PolicyVersion{}, kelso.New(problem.InvalidInput, "policy: empty document")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	h := sha256.Sum256([]byte(source))
	for _, v := range s.versions[wsp] {
		if v.Hash == h {
			return s.view(wsp, v), nil
		}
	}
	v := core.PolicyVersion{
		Version: len(s.versions[wsp]) + 1, Hash: h, Author: author, CreatedAt: time.Now().UTC(), Source: source,
		ETag: `"` + hex.EncodeToString(h[:]) + `"`, Document: document(source),
	}
	s.versions[wsp] = append(s.versions[wsp], v)
	return s.view(wsp, v), nil
}

// Active implements core.PolicyStore.
func (s *PolicyStore) Active(_ context.Context, wsp core.WorkspaceID) (core.PolicyVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	a := s.active[wsp]
	if a == 0 {
		return core.PolicyVersion{}, kelso.New(problem.NotFound, "no active policy")
	}
	return s.view(wsp, s.versions[wsp][a-1]), nil
}

// Get implements core.PolicyStore.
func (s *PolicyStore) Get(_ context.Context, wsp core.WorkspaceID, version int) (core.PolicyVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if version < 1 || version > len(s.versions[wsp]) {
		return core.PolicyVersion{}, kelso.New(problem.NotFound, "policy version")
	}
	return s.view(wsp, s.versions[wsp][version-1]), nil
}

// Activate implements core.PolicyStore.
func (s *PolicyStore) Activate(ctx context.Context, wsp core.WorkspaceID, version int, by core.PrincipalID, ifMatch string, stepUp bool) (core.PolicyVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if version < 1 || version > len(s.versions[wsp]) {
		return core.PolicyVersion{}, kelso.New(problem.NotFound, "policy version")
	}
	if a := s.active[wsp]; ifMatch != "" && (a == 0 || s.versions[wsp][a-1].ETag != ifMatch) {
		return core.PolicyVersion{}, kelso.New(problem.Conflict, "If-Match does not match the active version")
	}
	if v := s.view(wsp, s.versions[wsp][version-1]); v.Widening && !stepUp {
		return core.PolicyVersion{}, kelso.New(problem.StepUpRequired, "widening policy change")
	}
	from := ""
	if a := s.active[wsp]; a != 0 {
		from = s.versions[wsp][a-1].ETag
	}
	if e := core.PolicyExpectedFrom(ctx); ifMatch == "" && from != "" && e != nil && e.ETag == "" {
		return core.PolicyVersion{}, kelso.New(problem.Conflict, "a policy version became active meanwhile: reload and try again")
	}
	if s.Tx != nil {
		via, _ := core.AdminViaFrom(ctx)
		if err := s.Tx(ctx, wsp, func(q *store.Queries) error {
			return q.SetupModeLogPolicy(ctx, store.SetupModeLogPolicyParams{WorkspaceID: string(wsp), Version: int32(version), // #nosec G115 -- a handful
				Previous: int32(s.active[wsp]), By: string(by), At: time.Now(), Mode: via.SetupMode}) // #nosec G115 -- a handful
		}); err != nil {
			return core.PolicyVersion{}, err
		}
	}
	s.active[wsp] = version
	v := s.view(wsp, s.versions[wsp][version-1])
	core.PolicyWritten(ctx, from, v)
	return v, nil
}

// Test implements core.PolicyStore with the configured result.
func (s *PolicyStore) Test(_ context.Context, _ core.WorkspaceID, _ core.PolicyTestRequest) (core.PolicyTestResult, error) {
	return s.TestResult, nil
}

// Check implements core.PolicyStore.
func (s *PolicyStore) Check(_ context.Context, _ core.WorkspaceID, source, _ string) (core.PolicyCheck, error) {
	if s.CheckResult.Error != nil || s.CheckResult.Valid {
		return s.CheckResult, nil
	}
	if source == "" {
		return core.PolicyCheck{Error: &core.PolicyProblem{Message: "empty document"}, Lint: []core.PolicyLint{}}, nil
	}
	return core.PolicyCheck{Valid: true, Lint: []core.PolicyLint{}, Document: document(source)}, nil
}

// document stands in for a version's canonical JSON: the source read as YAML and written as JSON with sorted keys
// (comments and layout dropped), or the source as a JSON string when it isn't YAML.
func document(source string) json.RawMessage {
	var v any
	if err := yaml.Unmarshal([]byte(source), &v); err == nil {
		if b, err := json.Marshal(v); err == nil {
			return b
		}
	}
	b, _ := json.Marshal(source)
	return b
}

// Coverage implements core.PolicyStore.
func (s *PolicyStore) Coverage(_ context.Context, _ core.WorkspaceID, _ string, con core.ConnectionRef, ops []core.OpRef) ([]core.OpCoverage, error) {
	s.mu.Lock()
	s.CoverageAsked = append(s.CoverageAsked, con.Label)
	s.mu.Unlock()
	out := make([]core.OpCoverage, len(ops))
	for i, op := range ops {
		out[i] = core.OpCoverage{Op: op.ID, Status: core.CoverageNeedsRule, Rules: []core.RuleCoverage{}}
		if s.Covered[op.ID] {
			out[i].Status = core.CoverageCovered
			out[i].Rules = []core.RuleCoverage{{ID: "fake-" + op.ID, Outcome: core.OutcomeAllow}}
		}
	}
	return out, nil
}

// DraftRule implements core.PolicyStore.
func (s *PolicyStore) DraftRule(_ context.Context, wsp core.WorkspaceID, d core.PolicyRuleDraft) (core.PolicyDraft, error) {
	if s.Drafted != nil {
		return *s.Drafted, nil
	}
	src := d.Source
	if src == "" {
		s.mu.Lock()
		s.init()
		if a := s.active[wsp]; a > 0 {
			src = s.versions[wsp][a-1].Source
		}
		s.mu.Unlock()
	}
	id := d.Kind + "-" + d.Op
	return core.PolicyDraft{Source: src + "\n# " + d.Connection + ": " + id + "\n", Rule: id, Path: "connections." + d.Connection + ".rules[0]",
		Lint: []core.PolicyLint{}}, nil
}

// RenameConnection implements core.PolicyStore: a new active version whose source names the rename, refused with
// RenameRefused when set.
// within runs in a transaction of Tx; RenameFailAfter, when set, fails that transaction after within ran (a crash
// before the commit), and nothing is recorded.
func (s *PolicyStore) RenameConnection(ctx context.Context, wsp core.WorkspaceID, from, to string, by core.PrincipalID,
	within func(q *store.Queries, v core.PolicyVersion) error) (core.PolicyVersion, error) {
	if s.RenameRefused != nil {
		return core.PolicyVersion{}, s.RenameRefused
	}
	if s.Tx == nil {
		return core.PolicyVersion{}, errors.New("fakes: PolicyStore.Tx is not set")
	}
	s.mu.Lock()
	s.init()
	next := core.PolicyVersion{Version: len(s.versions[wsp]) + 1, Author: by, Active: true}
	s.mu.Unlock()
	err := s.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := within(q, next); err != nil {
			return err
		}
		return s.RenameFailAfter
	})
	if err != nil {
		return core.PolicyVersion{}, err
	}
	v, err := s.Create(ctx, wsp, by, "connection "+from+" renamed "+to)
	if err != nil {
		return v, err
	}
	s.mu.Lock()
	s.active[wsp] = v.Version
	s.Renamed = append(s.Renamed, from+"->"+to)
	v = s.view(wsp, s.versions[wsp][v.Version-1])
	s.mu.Unlock()
	return v, nil
}

// CheckConnection implements core.PolicyStore: CheckErr, when set.
func (s *PolicyStore) CheckConnection(_ context.Context, _ core.WorkspaceID, con core.ConnectionRef, _ string, _ []core.DefaultLock, _ core.PrincipalID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Checked = append(s.Checked, con)
	return s.CheckErr
}

// EnsureConnection implements core.PolicyStore: it records the default locks (DefaultLocks) and a new active
// version whose source names the connection.
func (s *PolicyStore) EnsureConnection(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, preset string, locks []core.DefaultLock, by core.PrincipalID) (core.PolicyVersion, error) {
	label := con.Label
	s.mu.Lock()
	if s.DefaultLocks == nil {
		s.DefaultLocks = map[string][]core.DefaultLock{}
	}
	s.DefaultLocks[label] = locks
	s.mu.Unlock()
	v, err := s.Create(ctx, wsp, by, "connection "+label+" preset "+preset)
	if err != nil {
		return v, err
	}
	s.mu.Lock()
	s.init()
	s.active[wsp] = v.Version
	v = s.view(wsp, s.versions[wsp][v.Version-1])
	s.mu.Unlock()
	return v, nil
}
