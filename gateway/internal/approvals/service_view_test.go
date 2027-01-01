package approvals

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/mcpwire"
)

func TestServiceChoicesKeepTheirPositionsAndMakeHiddenCharactersVisible(t *testing.T) {
	pending := mcpwire.Pending{Deadline: 1, Questions: []mcpwire.Question{{Message: "Allow \u202ethis\u0001? ![image](https://service.example/image)", Choices: []mcpwire.Choice{
		{Label: "Same answer", Lifetime: "once"}, {Label: "Same answer", Lifetime: "unknown"}, {Label: "Save it", Lifetime: "lasting", Memory: "For this tool"},
	}}}}
	shown := questionDisplay(pending, false)
	form := shown.Questions[0]
	if strings.ContainsRune(form.Message, '\u202e') || strings.ContainsRune(form.Message, '\u0001') || len(shown.Escapes) == 0 {
		t.Fatal("hidden characters remained invisible")
	}
	if !strings.Contains(form.Message, "![image](https://service.example/image)") {
		t.Fatal("service's literal words changed")
	}
	if len(form.Choices) != 3 || form.Choices[0].Index != 0 || form.Choices[1].Index != 1 || form.Choices[0].Label != form.Choices[1].Label {
		t.Fatal("same-looking choices lost their original order")
	}
	if !form.Choices[0].Available || form.Choices[1].Available || form.Choices[2].Available || !strings.Contains(form.Choices[1].Reason, "does not say") {
		t.Fatal("unknown or lasting choice became one-time")
	}
	admin := questionDisplay(pending, true)
	if !admin.Questions[0].Choices[1].Available || !admin.Questions[0].Choices[2].Available {
		t.Fatal("settings permission cannot take a lasting choice")
	}
}

func TestAServiceChoiceWithUnknownLifetimeNeedsSettingsPermission(t *testing.T) {
	for _, choices := range [][]mcpwire.Choice{nil, {{Label: "Remember", Lifetime: "unknown"}}, {{Label: "Remember", Lifetime: "lasting"}}} {
		pending := mcpwire.Pending{Questions: []mcpwire.Question{{Message: "Allow?", Choices: choices}}}
		shown := questionDisplay(pending, false)
		if shown.Questions[0].AcceptAvailable {
			t.Fatal("no eligible choice but accept is available")
		}
		if !questionDisplay(pending, true).Questions[0].AcceptAvailable {
			t.Fatal("settings permission is not applied")
		}
	}
}

func TestTheDisplayedServiceQuestionMatchesTheIndependentSDKVector(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/service-question.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Pending       mcpwire.Pending `json:"pending"`
		DisplayDigest string          `json:"display_digest"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	shown := questionDisplay(fixture.Pending, false)
	if shown.DisplayDigest != fixture.DisplayDigest {
		t.Fatal("display binding differs from the SDK vector")
	}
	fixture.Pending.Questions[0].Message = "Another question"
	if questionDisplay(fixture.Pending, false).DisplayDigest == shown.DisplayDigest {
		t.Fatal("changed words kept the same display binding")
	}
}
