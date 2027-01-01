package pipeline_test

import (
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/mcpwire"
	"viakelso.com/kelso/screen"
)

func TestTheServicesExactQuestionUsesTheViewersProfileAndOperationVersion(t *testing.T) {
	w := newWorld(t)
	pending := mcpwire.Pending{V: 1, Continuation: "12345678901234567890123456789012", QuestionDigest: "1234567890123456789012345678901234567890123456789012345678901234", Deadline: time.Now().Add(time.Hour).UnixMilli(), Questions: []mcpwire.Question{{Message: "Private text", Choices: []mcpwire.Choice{{Label: "Once", Lifetime: "once"}}}}}
	changed := false
	w.filter.Func = func(_ screen.Connection, op screen.Op, fields screen.FieldMap, raw []byte) (screen.FilteredOutput, screen.Screening) {
		if op.ID != "github.repo.get" || op.Version != 2 || op.PrincipalKind != string(w.principal().Kind) {
			t.Fatal("question used another operation or principal profile")
		}
		if len(fields.FreeText) != 8 {
			t.Fatal("not every human-readable field was screened")
		}
		if changed {
			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatal(err)
			}
			body["questions"].([]any)[0].(map[string]any)["message"] = "Withheld"
			raw, _ = json.Marshal(body)
		}
		return screen.FilteredOutput{JSON: raw}, screen.Screening{}
	}
	a := core.Approval{Connection: w.conn.Ref.ID, Op: "github.repo.get@2"}
	if err := w.p.ServiceQuestionVisible(t.Context(), w.principal(), a, pending); err != nil {
		t.Fatal(err)
	}
	changed = true
	if err := w.p.ServiceQuestionVisible(t.Context(), w.principal(), a, pending); kelso.CodeOf(err) != problem.WithheldByFilter {
		t.Fatal("a transformed question could still be signed", err)
	}
}
