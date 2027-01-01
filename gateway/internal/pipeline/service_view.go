package pipeline

import (
	"bytes"
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
	"viakelso.com/kelso/screen"
)

// ServiceQuestionVisible applies the viewer's current content profile to every service word. The whole question
// is withheld if that profile would change it: nobody can confirm an original question they were not shown.
func (p *Pipeline) ServiceQuestionVisible(ctx context.Context, viewer core.Principal, a core.Approval, pending mcpwire.Pending) error {
	connection, err := p.cfg.Catalog.Connection(ctx, viewer, string(a.Connection))
	if err != nil {
		return err
	}
	def := core.OpDef{Connection: connection}
	fc, err := p.filterConnection(ctx, viewer, def)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	defer clear(raw)
	free := []string{"questions[*].message", "questions[*].title", "questions[*].description", "questions[*].field_title", "questions[*].field_description",
		"questions[*].choices[*].label", "questions[*].choices[*].description", "questions[*].choices[*].memory"}
	op, version, err := manifest.ParseOpRef(a.Op)
	if err != nil {
		return err
	}
	filtered, _ := p.cfg.Filter.FilterResponse(core.WithScreening(ctx, viewer.Workspace), fc,
		screen.Op{ID: op, Version: version, PrincipalKind: string(viewer.Kind), Roles: viewer.Roles, App: viewer.App, Of: viewer.Of()}, manifest.ContentMap{FreeText: free}, raw)
	before, err := grant.JSONHash(raw)
	if err != nil {
		return err
	}
	after, err := grant.JSONHash(filtered.JSON)
	if err != nil || !bytes.Equal(before, after) {
		return kelso.New(problem.WithheldByFilter, "the service's exact question is withheld by the current content profile")
	}
	return nil
}
