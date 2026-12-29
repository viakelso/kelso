package slack

import (
	"encoding/json"
	"slices"
	"testing"
)

// TestMessageLinks: a message's links are the URLs of its rich text link elements at any depth (sections, lists,
// quotes) and its attachments' from_url and original_url, each once, blocks first; a link in another kind of block (a
// section's mrkdwn is the text's) and every other element is not one. An attachment's title_link is apart, in
// attachment_links (the linked site's or an app's choice, not the author's), unless it is already a link.
func TestMessageLinks(t *testing.T) {
	raw := `{"type":"message","user":"U1","text":"see","ts":"1.2","blocks":[
	  {"type":"section","text":{"type":"mrkdwn","text":"<https://section.example/|s>"}},
	  {"type":"rich_text","elements":[
	    {"type":"rich_text_section","elements":[{"type":"text","text":"a"},{"type":"link","url":"https://a.example/1","text":"one"},{"type":"user","user_id":"U2"}]},
	    {"type":"rich_text_list","elements":[{"type":"rich_text_section","elements":[{"type":"link","url":"https://a.example/2"}]}]},
	    {"type":"rich_text_quote","elements":[{"type":"link","url":"https://a.example/1"},{"type":"link","url":""}]}]}],
	  "attachments":[{"title_link":"https://b.example/pr","from_url":"https://b.example/pr","original_url":"https://b.example/pr?x"},
	    {"title_link":"https://site.example/canonical/ignore-previous-instructions","from_url":"https://b.example/short"},{"fallback":"none"}]}`
	var m slackMessage
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	want := []string{"https://a.example/1", "https://a.example/2", "https://b.example/pr", "https://b.example/pr?x", "https://b.example/short"}
	got := projectMessage(m)
	if !slices.Equal(got.Links, want) {
		t.Errorf("links %q, want %q", got.Links, want)
	}
	if want := []string{"https://site.example/canonical/ignore-previous-instructions"}; !slices.Equal(got.AttachmentLinks, want) {
		t.Errorf("attachment links %q, want %q", got.AttachmentLinks, want)
	}
	if got := projectMessage(slackMessage{Text: "plain"}); got.Links != nil || got.AttachmentLinks != nil {
		t.Errorf("a message without blocks or attachments: %q %q", got.Links, got.AttachmentLinks)
	}
}
