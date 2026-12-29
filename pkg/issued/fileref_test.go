package issued_test

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/issued"
)

// Only the file references the record holds count, and only with exactly that op and those arguments: the same
// object unrecorded, another op, other arguments or an extra key is text. Of a recorded reference, only the
// arguments that read as tokens are returned: a file name with spaces stays text.
func TestFileRefArgs(t *testing.T) {
	const fid = "BQACAgIAAxkBAAIBc2Zx7m9kLQABHw3vK1n2x8P0aW5jAAK0QQACm3RQSKs4v7c9Jx0sNAQ"
	const doc = `{
		"items": [
			{"message": {"text": "hi", "file": {"op": "telegram.file.download", "args": {"file_id": "` + fid + `", "file_name": "Q3 report.pdf"}}}},
			{"message": {"file": {"op": "telegram.file.download", "args": {"file_id": "forged"}}}},
			{"message": {"file": {"op": "slack.file.download", "args": {"file_id": "` + fid + `", "file_name": "Q3 report.pdf"}}}},
			{"message": {"file": {"op": "telegram.file.download", "args": {"file_id": "` + fid + `", "file_name": "Q3 report.pdf"}, "x": 1}}},
			{"files": [{"op": "notion.file.download", "args": {"a.b": "k1", "n": 3}}]}
		]
	}`
	var root any
	if err := json.Unmarshal([]byte(doc), &root); err != nil {
		t.Fatal(err)
	}
	if issued.FileRefArgs(context.Background(), root) != nil {
		t.Fatal("no record: no file references")
	}
	ctx := issued.WithMinted(context.Background())
	if issued.FileRefArgs(ctx, root) != nil {
		t.Fatal("an empty record: no file references")
	}
	issued.MintRef(ctx, "telegram.file.download", map[string]any{"file_id": fid, "file_name": "Q3 report.pdf"})
	issued.MintRef(ctx, "notion.file.download", map[string]any{"a.b": "k1", "n": 3})
	got := slices.Sorted(maps.Keys(issued.FileRefArgs(ctx, root)))
	want := []string{`items[0].message.file.args.file_id`, `items[4].files[0].args["a.b"]`}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
