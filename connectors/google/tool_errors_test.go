package google_test

import (
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// Google's tools say in a sentence only what is wrong. A missing item has to be told from a bad call, and the message of a draft,
// whose id a list of messages can give, has to lead to the operations that read it.
func TestWhatGooglesToolsSayIsNamed(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for _, c := range []struct {
		op    kit.AnyOp
		input string
	}{
		{google.MessageGet, `{"id":"nosuchmessage"}`},
		{google.ThreadGet, `{"id":"nosuchthread"}`},
		{google.DraftGet, `{"id":"nosuchdraft"}`},
		{google.MessageLabelsUpdate, `{"id":"nosuchmessage","add":["STARRED"]}`},
		{google.EventGet, `{"calendar":"primary","event":"nosuchevent"}`},
		{google.EventList, `{"calendar":"nobody@example.com"}`},
		{google.FileGet, `{"id":"nosuchfile"}`},
		{google.FileTextGet, `{"id":"nosuchfile"}`},
	} {
		if _, _, err := e.byTool(c.op, c.input, false); classOf(err) != string(kit.ErrNotFound) {
			t.Errorf("%s of something missing: %v", c.op.Definition().ID, err)
		}
	}
	_, _, err := e.byTool(google.MessageGet, `{"id":"md5002"}`, false) // the message of GmailDraftReply
	var failed *kit.Error
	if !errors.As(err, &failed) || failed.Class != kit.ErrInvalidInput || !strings.Contains(failed.Reason, "google.draft") {
		t.Errorf("the message of a draft: %v", err)
	}
}
