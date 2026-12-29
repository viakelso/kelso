package slack

// Links between items (1.22.0; 09 Links between items): the URLs a message carries outside its text, so a client can
// tell that a message and another service's item are about the same work. A message's text (mrkdwn) holds the
// links its author typed as <url|label>; blocks and attachments hold more that the text may not: a rich text link
// element of the message's blocks (what Slack's composer writes), an attachment's from_url and original_url (the
// URL a link unfurl was made for), and an attachment's title_link (a link unfurl's or an app's attachment's).
//
// links are the message author's text: the field maps screen them as free text by the message's user.
// attachment_links, an attachment's title_link, are the linked site's or an app's: free text without an author, so
// never trusted. Nothing else of a block or an attachment is projected. Slack bounds how many there can be: "up to 50 blocks in each message"
// (Block Kit, docs.slack.dev) and "a maximum of 100 attachments" (chat.postMessage, too_many_attachments), so the
// list is not cut.

// slackBlock is a block of a message; only rich text blocks carry link elements.
type slackBlock struct {
	Type     string             `json:"type"`
	Elements []slackRichElement `json:"elements"`
}

// slackRichElement is an element of a rich text block: a section, list, quote or preformatted element holding more
// elements, or a leaf (text, link, user, emoji, …). A link has its URL.
type slackRichElement struct {
	Type     string             `json:"type"`
	URL      string             `json:"url"`
	Elements []slackRichElement `json:"elements"`
}

// slackAttachment is a message attachment's links.
type slackAttachment struct {
	TitleLink   string `json:"title_link"`
	FromURL     string `json:"from_url"`
	OriginalURL string `json:"original_url"`
}

// messageLinks returns the distinct URLs the message's author put in it: its rich text link elements, at any depth,
// and its attachments' from_url and original_url (the URL a link unfurl was made for), in the order they appear
// (blocks first); then, apart, the distinct title_link of its attachments that are not among them. A title_link is
// not the author's text: an unfurl takes it from the linked site (its canonical URL), an app's attachment from the
// app. Either list is nil when empty.
func messageLinks(m slackMessage) (links, attachmentLinks []string) {
	seen := map[string]bool{}
	add := func(out *[]string, u string) {
		if u != "" && !seen[u] {
			seen[u] = true
			*out = append(*out, u)
		}
	}
	var walk func([]slackRichElement)
	walk = func(es []slackRichElement) {
		for _, e := range es {
			if e.Type == "link" {
				add(&links, e.URL)
			}
			walk(e.Elements)
		}
	}
	for _, b := range m.Blocks {
		if b.Type == "rich_text" {
			walk(b.Elements)
		}
	}
	for _, a := range m.Attachments {
		add(&links, a.FromURL)
		add(&links, a.OriginalURL)
	}
	for _, a := range m.Attachments {
		add(&attachmentLinks, a.TitleLink)
	}
	return links, attachmentLinks
}
