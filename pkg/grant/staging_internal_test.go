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
					a.SH = make([]byte, 31)
				}
			}} {
				if name == "wrong generation" && op == OpStagingDrop {
					continue
				} // both known and unknown numbers are destructive
				changed := g
				change(&changed.Act)
				if err := Validate(changed); err == nil {
					t.Errorf("%s accepted", name)
				}
			}
		})
	}
}

func TestSealedStageGrantNeedsTheBodyBindingButNoOAuthState(t *testing.T) {
	g := sampleGrant()
	g.Act = Action{K: ActionCredential, Op: OpStagingStage, Slot: "default", Gen: 1, StagingHash: make([]byte, 32)}
	if err := Validate(g); err != nil {
		t.Fatal(err)
	}
	g.Act.StagingHash = nil
	if err := Validate(g); err == nil {
		t.Fatal("sealed stage without its digest accepted")
	}
	g.Act.Op = "oauth.complete"
	if err := Validate(g); err == nil {
		t.Fatal("ordinary OAuth accepted without its state hash")
	}
}

// Only begin and destructive drop may omit the broker-assigned number.
func TestStagingUnknownNumberOnlyBeginsOrDrops(t *testing.T) {
	for _, op := range []string{OpStagingBegin, OpStagingDrop, OpStagingStage, OpStagingActivate} {
		g := sampleGrant()
		g.Act = Action{K: ActionCredential, Op: op, Slot: "default", StagingHash: make([]byte, 32)}
		err := Validate(g)
		if (err == nil) != (op == OpStagingBegin || op == OpStagingDrop) {
			t.Error("wrong zero-number admission", op)
		}
	}
}
