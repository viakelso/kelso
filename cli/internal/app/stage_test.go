//go:build unix

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// Uploads: `file@=path` on a staged-file field stages the file through the file-read rule and passes
// its reference; `file@=-` stages standard input; `kelso file stage` prints the stage.

func withUploadOp(h *harness) *map[string]any {
	op := gen.CatalogOp{
		Id: "telegram.document.send", Title: "Send a file", Kind: gen.CatalogOpKindWrite, Version: 1, Hash: "h",
		Effects: []string{"outward"},
		InputSchema: gen.JSONObject{
			"type": "object", "required": []any{"chat_id", "file"}, "additionalProperties": false,
			"properties": map[string]any{
				"chat_id": map[string]any{"type": "integer"},
				"caption": map[string]any{"type": "string"},
				"file": map[string]any{"type": "object", "x-kelso": []any{"stage"}, "required": []any{"stage"},
					"properties": map[string]any{"stage": map[string]any{"type": "string"}, "sha256": map[string]any{"type": "string"}}},
			},
		},
		OutputSchema: gen.JSONObject{"type": "object"},
	}
	op.Connections = append(op.Connections, struct {
		BrokerUpgradeNeeded *bool                           `json:"broker_upgrade_needed,omitempty"`
		Connection          string                          `json:"connection"`
		Label               *string                         `json:"label,omitempty"`
		Outcome             gen.CatalogOpConnectionsOutcome `json:"outcome"`
		ProviderRule        *string                         `json:"provider_rule,omitempty"`
	}{Connection: conID, Label: label("work-tg"), Outcome: gen.CatalogOpConnectionsOutcomeAllow})
	h.g.Catalog = gen.Catalog{Ops: []gen.CatalogOp{op}}
	var body map[string]any
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		body = *req.Body
		return okResult(map[string]any{"message_id": 7})
	}
	return &body
}

func TestUploadItemStagesTheFile(t *testing.T) {
	h := newHarness(t)
	h.login()
	body := withUploadOp(h)
	path := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(path, []byte("nightly report: all green\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("telegram", "document", "send", "chat_id=-100", "caption=Nightly", "file@="+path, "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if len(h.g.Staged) != 1 || string(h.g.Staged[0].Data) != "nightly report: all green\n" || h.g.Staged[0].Name != "report.txt" {
		t.Fatalf("staged %+v", h.g.Staged)
	}
	f, _ := (*body)["file"].(map[string]any)
	if f["stage"] != h.g.Staged[0].ID || (*body)["caption"] != "Nightly" {
		t.Fatalf("op input %v", *body)
	}
	if !strings.Contains(r.err, "staged report.txt as "+h.g.Staged[0].ID) {
		t.Fatalf("stderr %q", r.err)
	}
}

func TestUploadItemStagesStdin(t *testing.T) {
	h := newHarness(t)
	h.login()
	body := withUploadOp(h)
	r := h.runIn("piped bytes", "telegram", "document", "send", "chat_id=-100", "file@=-", "--file-name", "logs.txt", "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if len(h.g.Staged) != 1 || string(h.g.Staged[0].Data) != "piped bytes" || h.g.Staged[0].Name != "logs.txt" {
		t.Fatalf("staged %+v", h.g.Staged)
	}
	if f, _ := (*body)["file"].(map[string]any); f["stage"] != h.g.Staged[0].ID {
		t.Fatalf("op input %v", *body)
	}
	// A path as the name is refused before anything is staged.
	if r := h.runIn("x", "telegram", "document", "send", "chat_id=-100", "file@=-", "--file-name", "../x"); r.code != 2 {
		t.Fatalf("a path as --file-name: exit %d", r.code)
	}
}

func TestUploadItemRefusesKelsoFiles(t *testing.T) {
	h := newHarness(t)
	h.login()
	withUploadOp(h)
	secret := filepath.Join(h.dir, "staged-secret.txt")
	if err := os.WriteFile(secret, []byte("not for upload"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("telegram", "document", "send", "chat_id=-100", "file@="+secret)
	if r.code != 2 || !strings.Contains(r.err, "file_refused") && !strings.Contains(r.err, "kelso config") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if len(h.g.Staged) != 0 {
		t.Fatal("a kelso file was staged")
	}
}

func TestFileStageCommand(t *testing.T) {
	h := newHarness(t)
	h.login()
	path := filepath.Join(t.TempDir(), "diagram.txt")
	if err := os.WriteFile(path, []byte("boxes and arrows"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("file", "stage", path, "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	v := r.json(t)
	if v["stage"] != h.g.Staged[0].ID || v["name"] != "diagram.txt" || v["size"] != float64(16) || v["sha256"] == "" {
		t.Fatalf("output %v", v)
	}
}
