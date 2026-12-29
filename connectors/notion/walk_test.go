package notion_test

import (
	"errors"
	"fmt"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
)

// TestWalkDepth: a nested block maxDepth levels below its page is found by notion.block.list and notion.block.get
// within one run's request cap (kit.MaxRequests), and one level deeper is not_found, never the request cap's
// refusal: the walk's bound is derived from the cap, so the run's last request is the one the cap allows.
func TestWalkDepth(t *testing.T) {
	if notion.MaxDepth != kit.MaxRequests-2 {
		t.Fatalf("maxDepth %d, want kit.MaxRequests-2", notion.MaxDepth)
	}
	env := fakes.Start(t)
	// A chain of toggles below the page: ids[0] on the page, each next one inside the one before.
	parent := fakes.NotionParent{Type: "page_id", ID: fakes.NotionFilesPage}
	ids := make([]string, notion.MaxDepth+2)
	for i := range ids {
		ids[i] = fmt.Sprintf("b2000000-0000-4000-8000-%012x", i)
		env.Notion.PutBlock(fakes.NotionBlock{ID: ids[i], Type: "toggle", Parent: parent, EditedBy: fakes.NotionBob})
		parent = fakes.NotionParent{Type: "block_id", ID: ids[i]}
	}
	run := func(opID, page, block string) (int, error) {
		t.Helper()
		ctx, op := fileCtx(t, env, opID)
		in := map[string]any{"block": block}
		if page != "" {
			in["page"] = page
		}
		_, err := op.Invoke(ctx, jsonInput(t, in))
		if len(ctx.Violations) != 0 || errors.Is(err, kit.ErrRequestCap) {
			t.Errorf("%s %s: past the request cap: %v %v", opID, block, err, ctx.Violations)
		}
		return len(ctx.Asked), err
	}
	notFound := func(err error) bool {
		var ke *kit.Error
		return errors.As(err, &ke) && ke.Class == kit.ErrNotFound
	}

	// block.list: the page check, one read a level, the children list.
	if n, err := run("notion.block.list", fakes.NotionFilesPage, ids[notion.MaxDepth-1]); err != nil || n != kit.MaxRequests {
		t.Errorf("block.list at %d levels: %v, %d requests", notion.MaxDepth, err, n)
	}
	if n, err := run("notion.block.list", fakes.NotionFilesPage, ids[notion.MaxDepth]); !notFound(err) || n != kit.MaxRequests-1 {
		t.Errorf("block.list at %d levels: %v, %d requests", notion.MaxDepth+1, err, n)
	}
	// block.get: the block, one read a parent, the page check.
	if n, err := run("notion.block.get", "", ids[notion.MaxDepth]); err != nil || n != kit.MaxRequests {
		t.Errorf("block.get under %d parents: %v, %d requests", notion.MaxDepth, err, n)
	}
	if _, err := run("notion.block.get", "", ids[notion.MaxDepth+1]); !notFound(err) {
		t.Errorf("block.get under %d parents: %v", notion.MaxDepth+1, err)
	}
}
