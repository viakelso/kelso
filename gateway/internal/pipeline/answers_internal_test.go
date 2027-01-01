package pipeline

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/screen/markers"
)

// A kept path through a list holds for each of its objects, and what is left out has its marker in each. An album's answer is such a
// list: without this it would show the chat's title, or lose the ids of the messages.
func TestKeptPathsGoIntoLists(t *testing.T) {
	doc := map[string]any{"messages": []any{
		map[string]any{"message_id": 1, "text": "Photos", "chat": map[string]any{"id": 7, "title": "Layoffs"}},
		map[string]any{"message_id": 2, "chat": map[string]any{"id": 7, "title": "Layoffs"}},
	}}
	var left leftOut
	left.prune(doc, "", []string{"messages.message_id", "messages.chat.id"})
	b, err := json.Marshal(doc)
	if want := `{"messages":[{"chat":{"id":7},"message_id":1},{"chat":{"id":7},"message_id":2}]}`; err != nil || string(b) != want {
		t.Fatalf("kept %s %v, want %s", b, err, want)
	}
	scr := Screened{Output: b}
	left.mark(&scr)
	var got struct {
		Messages []struct {
			ID   int `json:"message_id"`
			Chat struct{ Title string }
		}
	}
	if err := json.Unmarshal(scr.Output, &got); err != nil || len(got.Messages) != 2 {
		t.Fatalf("%s %v", scr.Output, err)
	}
	for _, m := range got.Messages {
		if m.ID == 0 || m.Chat.Title != markers.ReadNotAllowed {
			t.Errorf("message %+v", m)
		}
	}
	if len(scr.Screening.Fields) != 2 {
		t.Errorf("screening names %+v, want the text and the title once each", scr.Screening.Fields)
	}

	// A list that holds something else than objects goes whole.
	doc = map[string]any{"messages": []any{"Layoffs"}}
	left = leftOut{}
	if left.prune(doc, "", []string{"messages.message_id"}); len(doc) != 0 || len(left.paths) != 1 {
		t.Errorf("kept %v, left out %v", doc, left.paths)
	}
}
