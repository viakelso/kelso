package mail_test

import (
	"testing"

	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
)

// Objects name what they left out: a folder whose name no op could take is cut from mail.folder.list's items (a
// \Noselect folder is no cut), and a keyword no op could take from a summary's labels (the server's own system
// flags are not labels, and no cut).
func TestObjectsNameTheirCuts(t *testing.T) {
	e := newEnv(t)
	e.box.addFolder("bad*name")
	e.box.addFolder("Parent")
	e.box.roles["Parent"] = `\Noselect`
	var folders mailc.FolderListOut
	e.must("mail.folder.list", map[string]any{}, &folders)
	if n := folders.Truncated["items"]; n == nil || *n != len(folders.Items)+1 {
		t.Errorf("folders: %d items, %v", len(folders.Items), folders.Truncated)
	}
	e.box.deliver("INBOX", "From: x@example.org\nSubject: s\n\nbody\n", `\Seen`, `\Recent`, "Work")
	e.box.deliver("INBOX", "From: x@example.org\nSubject: s\n\nbody\n", `\Seen`, "bad keyword", "Work")
	var p kit.Page[mailc.MessageSummary]
	e.must("mail.message.list", map[string]any{}, &p)
	if len(p.Items) != 2 {
		t.Fatalf("messages: %+v", p)
	}
	cuts := 0
	for _, s := range p.Items {
		if len(s.Labels) != 3 { // INBOX, \Seen, Work
			t.Errorf("labels: %v", s.Labels)
		}
		if n, cut := s.Truncated["labels"]; cut {
			cuts++
			if n == nil || *n != 4 {
				t.Errorf("a keyword no op could take: %v %v", s.Labels, s.Truncated)
			}
		}
	}
	if cuts != 1 {
		t.Errorf("one message has a keyword no op could take: %+v", p.Items)
	}
}
