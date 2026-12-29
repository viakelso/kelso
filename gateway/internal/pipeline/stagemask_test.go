package pipeline

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/screen"
)

// The approval card's staged-file name and preview go through the workspace's content filter (a rule there masks
// what the stage's built-in screening leaves), while the call keeps the stage's own facts.
func TestMaskStageFiltersTheCard(t *testing.T) {
	filter := &fakes.ContentFilter{Func: func(_ screen.Connection, _ screen.Op, _ screen.FieldMap, out []byte) (screen.FilteredOutput, screen.Screening) {
		return screen.FilteredOutput{JSON: []byte(strings.ReplaceAll(string(out), "ann@example.com", "[kelso:email]"))},
			screen.Screening{Pipeline: "test"}
	}}
	r := &run{p: &Pipeline{cfg: Config{Filter: filter}}, def: core.OpDef{Op: core.OpRef{ID: "slack.file.upload", Version: 1}}}
	st := &core.StageFacts{ID: "stg_x", Name: "ann@example.com.txt", Preview: "write to ann@example.com"}
	d := core.Descriptor{File: &core.FileDescriptor{Direction: core.FileUpload, Stage: st}}
	got := r.maskStage(context.Background(), d)
	if got.File.Stage.Preview != "write to [kelso:email]" || got.File.Stage.Name != "[kelso:email].txt" {
		t.Fatalf("card stage %+v", got.File.Stage)
	}
	if st.Preview != "write to ann@example.com" || d.File.Stage != st {
		t.Fatal("masking changed the call's own stage facts")
	}
}
