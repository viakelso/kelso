package app

import (
	"strings"
	"testing"
)

func TestPermissionsPreviewIsProspectiveWhenNothingWasSaved(t *testing.T) {
	for _, scenario := range []string{"denied", "held", "dry run"} {
		t.Run(scenario, func(t *testing.T) {
			h := newHarness(t)
			h.loginAdmin()
			h.g.StepUpAfter = 1
			args := []string{"permissions", "set", "--shortcut", "full-access"}
			wantCode := 0
			switch scenario {
			case "denied":
				h.g.StepUpOutcome = "denied"
				wantCode = 4
			case "held":
				h.g.Perms.HoldWidenings = true
				wantCode = 5
			case "dry run":
				args = append(args, "--dry-run")
			}
			r := h.run(args...)
			if r.code != wantCode {
				t.Fatalf("permissions set: exit %d, want %d", r.code, wantCode)
			}
			if !strings.Contains(r.err, "If saved: ") {
				t.Error("the preview must not read as the current settings")
			}
			if strings.Contains(r.err, "Saved as policy version") || len(h.g.Perms.Puts) != 0 {
				t.Error("a refused, held or dry-run change must not be reported or stored as saved")
			}
		})
	}
}

func TestPermissionsPreviewStillReportsTheSuccessfulSave(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	r := h.run("permissions", "set", "--shortcut", "approve-writes")
	if r.code != 0 || !strings.Contains(r.err, "If saved: ") || !strings.Contains(r.err, "Saved as policy version 2.") || len(h.g.Perms.Puts) != 1 {
		t.Fatal("the proposal and the successful save must be distinguished")
	}
	if r.json(t)["shortcut"] != "approve-writes" {
		t.Error("the result must carry the saved settings")
	}
}
