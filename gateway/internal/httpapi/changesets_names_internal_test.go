package httpapi

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/core"
)

type oneName struct{ ConnectionNames }

func (oneName) ShowNames(_ context.Context, _ core.WorkspaceID, lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.ReplaceAll(l, "con_x", "github@work")
	}
	return out
}

// The person who undoes a setup mode reads what others changed in the policy meanwhile: with the names of the connections, as
// in the set's own diffs. What the caller holds keeps the ids.
func TestAChangeSetShowsOthersChangesWithNames(t *testing.T) {
	s := &Server{cfg: Config{Names: oneName{}}}
	v := changeset.View{Items: []changeset.Item{{Diff: changeset.Diff{Lines: []changeset.Line{{Op: "+", Text: "con_x: {}"}}}}},
		PolicyByOthers: []changeset.PolicyChange{{Version: 2, Lines: []changeset.Line{{Op: "+", Text: "  con_x: { read: deny }"}}}}}
	g, err := s.genChangeSet(t.Context(), v)
	if err != nil {
		t.Fatal(err)
	}
	if got := (*(*g.PolicyChangesByOthers)[0].Lines)[0].Text; got != "  github@work: { read: deny }" {
		t.Errorf("a change by others: %q", got)
	}
	if got := (*g.Items[0].Diff.Lines)[0].Text; got != "github@work: {}" {
		t.Errorf("the set's own: %q", got)
	}
	if v.PolicyByOthers[0].Lines[0].Text != "  con_x: { read: deny }" || v.Items[0].Diff.Lines[0].Text != "con_x: {}" {
		t.Error("the names were written into the view")
	}
}
