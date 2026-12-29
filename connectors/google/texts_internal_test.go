package google

import (
	"strings"
	"testing"
)

// A summary's subject and signal header values are cut at the connection's max_body_chars (the longest text a read
// returns), each cut named with the text's length on the object that holds it; within it they are whole.
func TestSummaryTextsFollowMaxBodyChars(t *testing.T) {
	subject, list := strings.Repeat("s", 50), strings.Repeat("l", 60)
	m := gmailMessage{ID: "m1", ThreadID: "t1", Payload: &gmailPart{Headers: []gmailHeader{
		{Name: "From", Value: "x@example.org"}, {Name: "Subject", Value: subject}, {Name: "List-Id", Value: list}}}}
	whole := summarize(&m, defaultSummarySizes)
	if whole.Subject != subject || whole.Headers[0].Value != list || whole.Truncated != nil || whole.Headers[0].Truncated != nil {
		t.Fatalf("whole: %+v", whole)
	}
	sz := defaultSummarySizes
	sz.chars = 30
	s := summarize(&m, sz)
	if len(s.Subject) != 30 || *s.Truncated["subject"] != 50 || len(s.Headers[0].Value) != 30 || *s.Headers[0].Truncated["value"] != 60 {
		t.Errorf("cut: %+v", s)
	}
	d, ok := summarizeDraft(&gmailDraft{ID: "d1", Message: &m}, defaultMaxRecipients, 30)
	if !ok || len(d.Subject) != 30 || *d.Truncated["subject"] != 50 {
		t.Errorf("draft: %+v", d)
	}
}
