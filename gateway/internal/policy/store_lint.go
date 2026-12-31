package policy

import (
	"context"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// lintApps reads the workspace's registered apps for the lint.
func lintApps(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) ([]LintApp, error) {
	rows, err := q.PolicyLintApps(ctx, string(wsp))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := make([]LintApp, len(rows))
	for i, r := range rows {
		out[i] = LintApp{ID: core.AppID(r.ID), Name: r.Name}
	}
	return out, nil
}

// lintWith lints doc against apps and places each finding on its source line and column, decoding the source once.
func lintWith(doc *Document, source string, apps []LintApp) ([]core.PolicyLint, int) {
	fs, omitted := Lint(doc, apps)
	out := make([]core.PolicyLint, len(fs))
	var x *SourceIndex
	if len(fs) > 0 {
		x = NewSourceIndex([]byte(source))
	}
	for i, f := range fs {
		line, col := x.Position(f.Path, f.Value)
		out[i] = core.PolicyLint{Code: f.Code, Path: f.Path, Rule: f.Rule, Message: f.Message, Line: line, Column: col}
		if f.Fix != nil {
			out[i].Fix = &core.PolicyLintFix{Value: f.Fix.Value, Replacement: f.Fix.Replacement}
		}
	}
	return out, omitted
}

// lint lints a parsed document in its own transaction.
func (s *Store) lint(ctx context.Context, wsp core.WorkspaceID, doc *Document, source string) ([]core.PolicyLint, int, error) {
	var apps []LintApp
	err := s.tx(ctx, wsp, func(q *store.Queries) (err error) {
		apps, err = lintApps(ctx, q, wsp)
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	lint, omitted := lintWith(doc, source, apps)
	return lint, omitted, nil
}

// lintVersion sets the lint findings of a stored version, in q's transaction.
func (s *Store) lintVersion(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, row store.PolicyVersion, v *core.PolicyVersion) error {
	p, err := s.compiled(row)
	if err != nil {
		return err
	}
	apps, err := lintApps(ctx, q, wsp)
	if err != nil {
		return err
	}
	v.Lint, v.LintOmitted = lintWith(p.Document(), row.Source, apps)
	return nil
}

// problemOf is the editor's view of a parse error: its path, line and message.
func problemOf(source string, err error) *core.PolicyProblem {
	var pe *ParseError
	if !errors.As(err, &pe) {
		return &core.PolicyProblem{Message: "invalid document"}
	}
	out := &core.PolicyProblem{Path: pe.Path, Message: pe.Msg}
	if m := lineRe.FindString(pe.Msg); m != "" && pe.Path == "" {
		// A YAML syntax or type error names its line itself.
		var n int
		for _, c := range m[len("line "):] {
			n = n*10 + int(c-'0')
		}
		out.Line = n
	} else if pe.Path != "" {
		out.Line = SourceLine([]byte(source), pe.Path)
	}
	return out
}

// placeInWritten moves the columns of lint from the source with ids to the one its author has, with names: an editor
// replaces the value it finds there.
func (s *Store) placeInWritten(ctx context.Context, wsp core.WorkspaceID, written string, lint []core.PolicyLint) error {
	if len(lint) == 0 {
		return nil
	}
	cons, err := s.connectionNames(ctx, wsp)
	if err != nil {
		return err
	}
	out, cuts, _ := resolveNames([]byte(written), cons)
	if len(cuts) == 0 {
		return nil
	}
	for i := range lint {
		if l := &lint[i]; l.Column > 0 {
			l.Column = writtenColumn([]byte(written), out, cuts, l.Line, l.Column)
		}
	}
	return nil
}

// Check implements core.PolicyStore.
func (s *Store) Check(ctx context.Context, wsp core.WorkspaceID, source, fixtures string) (core.PolicyCheck, error) {
	written := source
	source, doc, draft, err := s.parseSource(ctx, wsp, source)
	if err != nil {
		var ke *kelso.Error
		if errors.As(err, &ke) { // not about the document
			return core.PolicyCheck{}, err
		}
		return core.PolicyCheck{Error: problemOf(written, err), Lint: []core.PolicyLint{}}, nil
	}
	lint, omitted, err := s.lint(ctx, wsp, doc, source)
	if err != nil {
		return core.PolicyCheck{}, err
	}
	canon, err := doc.Canonical()
	if err != nil {
		return core.PolicyCheck{}, kelso.Wrap(problem.Internal, err, "")
	}
	if err := s.placeInWritten(ctx, wsp, written, lint); err != nil {
		return core.PolicyCheck{}, err
	}
	out := core.PolicyCheck{Valid: true, Lint: lint, LintOmitted: omitted, Document: canon}
	if fixtures != "" {
		cons, err := s.connectionNames(ctx, wsp)
		if err != nil {
			return core.PolicyCheck{}, err
		}
		if out.Fixtures, err = RunFixtures(draft, []byte(fixtures), cons); err != nil {
			return core.PolicyCheck{}, invalid(err)
		}
	}
	return out, nil
}

// DraftRule implements core.PolicyStore.
func (s *Store) DraftRule(ctx context.Context, wsp core.WorkspaceID, d core.PolicyRuleDraft) (core.PolicyDraft, error) {
	source := d.Source
	var active *Document
	if source == "" || d.Kind == DraftTrustShared {
		err := s.tx(ctx, wsp, func(q *store.Queries) error {
			row, found, err := activeRow(ctx, q, wsp)
			if err != nil {
				return err
			}
			if !found {
				return kelso.New(problem.NotFound, "no active policy")
			}
			if source == "" {
				source = row.Source
			}
			if d.Kind == DraftTrustShared {
				p, err := s.compiled(row)
				if err != nil {
					return err
				}
				active = p.Document()
			}
			return nil
		})
		if err != nil {
			return core.PolicyDraft{}, err
		}
	}
	cons, err := s.connectionNames(ctx, wsp)
	if err != nil {
		return core.PolicyDraft{}, err
	}
	resolved, errs := ResolveNames([]byte(source), cons)
	if len(errs) > 0 {
		return core.PolicyDraft{}, invalid(NamesError(errs))
	}
	source = string(resolved)
	if d.Connection != "" {
		id, why := resolveName(d.Connection, cons)
		if why != "" {
			return core.PolicyDraft{}, invalid(perr("connection", "%s", why))
		}
		d.Connection = id
	}
	var out DraftedRule
	if d.Kind == DraftTrustShared {
		out, err = ShareTrust([]byte(source), active, s.opts...)
	} else {
		out, err = AddRule([]byte(source), RuleDraft{Connection: d.Connection, Kind: d.Kind, Op: d.Op, App: d.App}, s.opts...)
	}
	if err != nil {
		return core.PolicyDraft{}, invalid(err)
	}
	doc, err := ParseDocument([]byte(out.Source), s.opts...)
	if err != nil {
		return core.PolicyDraft{}, invalid(err)
	}
	lint, omitted, err := s.lint(ctx, wsp, doc, out.Source)
	if err != nil {
		return core.PolicyDraft{}, err
	}
	return core.PolicyDraft{Source: out.Source, Rule: out.RuleID, Path: out.Path, Line: out.Line, Lint: lint, LintOmitted: omitted}, nil
}
