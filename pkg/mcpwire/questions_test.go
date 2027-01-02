package mcpwire

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"viakelso.com/kelso/pkg/grant"
)

func pending() Pending {
	return Pending{V: Protocol, Continuation: strings.Repeat("a", 32), QuestionDigest: strings.Repeat("b", 64), Deadline: 1,
		Questions: []Question{{Message: "Service asks: **allow** https://example.invalid/\u202e\x00", Choices: []Choice{{Label: "same", Lifetime: "unknown"}, {Label: "same", Lifetime: "once"}}}}}
}

// Equal-looking labels still select their original positions; neither text formatting nor control characters are
// interpreted or rewritten on the wire. The person-facing page must make those characters visible separately.
func TestAServiceChoiceKeepsItsPositionAndWords(t *testing.T) {
	p := pending()
	raw, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadPending(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Questions[0].Message != p.Questions[0].Message || got.Questions[0].Choices[0].Label != got.Questions[0].Choices[1].Label {
		t.Fatal("service words changed")
	}
	choice := 1
	r := Reply{V: Protocol, Mode: "answer", Continuation: p.Continuation, QuestionDigest: p.QuestionDigest, Answers: []Answer{{Action: "accept", Choice: &choice}}}
	if p.CheckAnswer(r) != nil {
		t.Fatal("second choice rejected")
	}
	raw, err = r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadReply(raw)
	if err != nil || decoded.Answers[0].Choice == nil || *decoded.Answers[0].Choice != 1 {
		t.Fatal("choice position changed")
	}
}

// A server can put input_required inside its ordinary result without creating the broker's pending envelope.
func TestAnOrdinaryServiceResultCannotAskForAnApproval(t *testing.T) {
	p := pending()
	raw, _ := p.Encode()
	nested, _ := json.Marshal(map[string]json.RawMessage{"result": raw})
	if _, err := ReadPending(nested); err == nil {
		t.Fatal("accepted nested server result as broker question")
	}
}

func TestAnAnswerCoversTheExactRoundAndEveryQuestion(t *testing.T) {
	p := pending()
	choice := 0
	good := Reply{V: Protocol, Mode: "answer", Continuation: p.Continuation, QuestionDigest: p.QuestionDigest, Answers: []Answer{{Action: "accept", Choice: &choice}}}
	for name, change := range map[string]func(*Reply){
		"other continuation":  func(r *Reply) { r.Continuation = strings.Repeat("c", 32) },
		"other question":      func(r *Reply) { r.QuestionDigest = strings.Repeat("d", 64) },
		"missing answer":      func(r *Reply) { r.Answers = nil },
		"extra answer":        func(r *Reply) { r.Answers = append(r.Answers, Answer{Action: "decline"}) },
		"missing choice":      func(r *Reply) { r.Answers = []Answer{{Action: "accept"}} },
		"other choice":        func(r *Reply) { i := 2; r.Answers = []Answer{{Action: "accept", Choice: &i}} },
		"cancel":              func(r *Reply) { r.Answers = []Answer{{Action: "cancel"}} },
		"decline with choice": func(r *Reply) { r.Answers = []Answer{{Action: "decline", Choice: &choice}} },
	} {
		t.Run(name, func(t *testing.T) {
			r := good
			change(&r)
			if p.CheckAnswer(r) == nil {
				t.Fatal("unbound answer accepted")
			}
		})
	}
	good.Answers = []Answer{{Action: "decline"}}
	if p.CheckAnswer(good) != nil {
		t.Fatal("protocol refusal rejected")
	}
}

func TestWireQuestionsRefuseAmbiguityAndExcess(t *testing.T) {
	p := pending()
	raw, _ := p.Encode()
	for name, body := range map[string][]byte{
		"duplicate":    []byte(strings.Replace(string(raw), `"v":1`, `"v":1,"v":1`, 1)),
		"opaque state": []byte(strings.Replace(string(raw), `"v":1`, `"v":1,"requestState":"synthetic"`, 1)),
		"excess":       append(raw, make([]byte, MaxQuestionBytes)...),
		"trailing":     append(raw, []byte(`{}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadPending(body); err == nil {
				t.Fatal("invalid question accepted")
			}
		})
	}
	p.Questions[0].Choices[0].Lifetime = "guessed"
	if _, err := p.Encode(); err == nil {
		t.Fatal("guessed lifetime accepted")
	}
}

// Result retrieval carries no new selection and can name only the exact previously committed answer.
func TestAResultRequestCannotCarryAnotherAnswer(t *testing.T) {
	p := pending()
	r := Reply{V: Protocol, Mode: "result", Continuation: p.Continuation, QuestionDigest: p.QuestionDigest, AnswerDigest: strings.Repeat("e", 64)}
	if r.Validate() != nil {
		t.Fatal("valid result lookup rejected")
	}
	r.Answers = []Answer{{Action: "decline"}}
	if r.Validate() == nil {
		t.Fatal("result lookup accepted an answer")
	}
	r.Answers = nil
	r.AnswerDigest = ""
	if r.Validate() == nil {
		t.Fatal("unbound result lookup accepted")
	}
}

func TestThePersonResponseBindingMatchesTheSharedSDKVector(t *testing.T) {
	raw, err := os.ReadFile("../../api/testvectors/service-question.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Pending       Pending `json:"pending"`
		Reply         Reply   `json:"reply"`
		DisplayDigest string  `json:"pending_digest"`
		AnswerDigest  string  `json:"answer_digest"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if err := fixture.Pending.CheckAnswer(fixture.Reply); err != nil {
		t.Fatal(err)
	}
	display, err := fixture.Pending.Encode()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := fixture.Reply.Encode()
	if err != nil {
		t.Fatal(err)
	}
	displayHash, err := grant.JSONHash(display)
	if err != nil {
		t.Fatal(err)
	}
	answerHash, err := grant.JSONHash(reply)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(displayHash) != fixture.DisplayDigest || hex.EncodeToString(answerHash) != fixture.AnswerDigest {
		t.Fatal("Go and the person's SDK bind different responses")
	}
}

func TestALiveQuestionKeepsItsLifecycleKindOnTheWire(t *testing.T) {
	p := pending()
	p.Live = true
	raw, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadPending(raw)
	if err != nil || !got.Live || got.QuestionDigest != p.QuestionDigest {
		t.Fatal("live question lost its lifecycle kind", err)
	}
	p.Live = false
	raw, err = p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"live"`) {
		t.Fatal("ordinary stateless confirmation gained live-session metadata")
	}
}
