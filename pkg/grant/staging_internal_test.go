package grant

import "testing"

func TestStagingGrantsRequireTheirVersionedBindingAndGeneration(t *testing.T) {
	for _, op := range []string{OpStagingBegin, OpStagingStage, OpStagingActivate, OpStagingDrop} {
		t.Run(op, func(t *testing.T) {
			g := sampleGrant()
			g.Act = Action{K: ActionCredential, Op: op, Slot: "default", StagingHash: make([]byte, 32)}
			if op != OpStagingBegin {
				g.Act.Gen = 1
			}
			if op == OpStagingStage {
				g.Act.SH = make([]byte, 32)
			}
			if err := Validate(g); err != nil {
				t.Fatal(err)
			}
			for name, change := range map[string]func(*Action){"missing binding": func(a *Action) { a.StagingHash = nil }, "short binding": func(a *Action) { a.StagingHash = make([]byte, 31) }, "unknown order": func(a *Action) { a.Op = "staging.unknown" }, "wrong generation": func(a *Action) {
				if a.Gen == 0 {
					a.Gen = 1
				} else {
					a.Gen = 0
				}
			}, "wrong state hash": func(a *Action) {
				if a.SH == nil {
					a.SH = make([]byte, 32)
				} else {
					a.SH = nil
				}
			}} {
				changed := g
				change(&changed.Act)
				if err := Validate(changed); err == nil {
					t.Errorf("%s accepted", name)
				}
			}
		})
	}
}
