package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// A tool's answer is screened in every string, and an embedded resource's blob is read decoded: a token a vendor
// server sends base64 in a resource is removed as it is in text (the blob is encoded again with the marker inside).
func TestMCPResultFieldMapReadsBlobs(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2", 9)
	blob := base64.StdEncoding.EncodeToString([]byte("config\ntoken=" + token + "\n"))
	out, _ := json.Marshal(map[string]any{"result": map[string]any{"content": []any{
		map[string]any{"type": "resource", "resource": map[string]any{"uri": "repo://a/b/.env", "blob": blob}},
	}}})
	con := DefaultFilterConnection(core.ConnectionRef{ID: "con_x", Label: "work"}, "")
	run := func(fm *screen.FieldMap) string {
		res, _ := filter.New().FilterResponse(context.Background(), con, screen.Op{ID: "mcp.tool", Version: 1}, *fm, out)
		var got struct {
			Result struct {
				Content []struct {
					Resource struct {
						Blob string `json:"blob"`
					} `json:"resource"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(res.JSON, &got); err != nil || len(got.Result.Content) != 1 {
			t.Fatalf("output %s: %v", res.JSON, err)
		}
		b, _ := base64.StdEncoding.DecodeString(got.Result.Content[0].Resource.Blob)
		return string(b)
	}
	if got := run(mcpFieldMap()); !strings.Contains(got, token) {
		t.Fatalf("the reference map should leave the blob unread: %q", got)
	}
	if got := run(mcpResultFieldMap()); strings.Contains(got, token) || !strings.Contains(got, "config") {
		t.Fatalf("the token in the blob passed: %q", got)
	}
}

// Binaries of a tool's answer fail closed: an image's and an audio clip's data, the data of a block under a type the
// spec doesn't name that declares a mimeType, and every blob (with or without a uri, in structuredContent too) that
// aren't text are withheld under a never_pass lock and otherwise passed and listed unscreened. A "data" string in
// structuredContent without a mimeType is ordinary text, and image data that can't be base64 at all is text the
// detectors read, lock or no lock.
func TestMCPResultFieldMapBinaries(t *testing.T) {
	png := base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 0, 0, 0xff, 0xfe})
	wav := base64.StdEncoding.EncodeToString([]byte{'R', 'I', 'F', 'F', 0, 0, 0xff})
	const code = "Your sign-in code is 482913"
	out, _ := json.Marshal(map[string]any{"result": map[string]any{
		"content": []any{
			map[string]any{"type": "image", "mimeType": "image/png", "data": png},
			map[string]any{"type": "audio", "mimeType": "audio/wav", "data": wav},
			map[string]any{"type": "resource", "resource": map[string]any{"uri": "f://a.bin", "blob": png}},
			map[string]any{"type": "video", "mimeType": "video/mp4", "data": png},
			map[string]any{"type": "resource", "resource": map[string]any{"mimeType": "image/png", "blob": png}},
			map[string]any{"type": "image", "mimeType": "image/png", "data": code},
		},
		"structuredContent": map[string]any{"data": "plain words, not base64", "blob": png},
	}})
	con := DefaultFilterConnection(core.ConnectionRef{ID: "con_x", Label: "work"}, "")
	type block struct {
		Data     string `json:"data"`
		Resource struct {
			Blob string `json:"blob"`
		} `json:"resource"`
	}
	type answer struct {
		Result struct {
			Content    []block `json:"content"`
			Structured struct {
				Data string `json:"data"`
				Blob string `json:"blob"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	run := func(locks []screen.Lock) (answer, screen.Screening) {
		c := con
		c.Locks = locks
		res, sc := filter.New().FilterResponse(context.Background(), c, screen.Op{ID: "mcp.tool", Version: 1}, *mcpResultFieldMap(), out)
		var got answer
		if err := json.Unmarshal(res.JSON, &got); err != nil || len(got.Result.Content) != 6 {
			t.Fatalf("output %s: %v", res.JSON, err)
		}
		return got, sc
	}
	binaries := func(a answer) []string {
		c := a.Result.Content
		return []string{c[0].Data, c[1].Data, c[2].Resource.Blob, c[3].Data, c[4].Resource.Blob, a.Result.Structured.Blob}
	}
	want := []string{"result.content[0].data", "result.content[1].data", "result.content[2].resource.blob",
		"result.content[3].data", "result.content[4].resource.blob", "result.structuredContent.blob"}
	got, sc := run(nil)
	if b := binaries(got); !slices.Equal(b, []string{png, wav, png, png, png, png}) {
		t.Fatalf("without a lock the binaries pass as they came: %+v", got)
	}
	slices.Sort(sc.Unscreened)
	if !slices.Equal(sc.Unscreened, want) {
		t.Fatalf("unscreened %v, want %v", sc.Unscreened, want)
	}
	for _, locks := range [][]screen.Lock{nil, {{Connection: "*", NeverPass: []string{screen.KindOTP}}}} {
		got, _ = run(locks)
		if d := got.Result.Content[5].Data; strings.Contains(d, "482913") || !strings.Contains(d, "kelso:") {
			t.Fatalf("locks %v: image data that isn't base64 is text the detectors read: %q", locks, d)
		}
		if got.Result.Structured.Data != "plain words, not base64" {
			t.Fatalf("structuredContent data is text: %+v", got.Result.Structured)
		}
	}
	got, _ = run([]screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP}}})
	for i, b := range binaries(got) {
		if b == png || b == wav {
			t.Fatalf("a never_pass lock withholds binary %d: %+v", i, got)
		}
	}
}
