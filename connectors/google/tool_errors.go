package google

import (
	"errors"
	"regexp"

	"viakelso.com/kelso/connectors/kit"
)

// callTool is kit.CallTool for Google's servers. They give a failed call a sentence and no code, so what kelso has to tell apart
// is read from the sentence. Google may reword it: the call then fails with its general class, and nothing else changes.
func callTool(ctx kit.Ctx, tool string, args, out any) error {
	err := kit.CallTool(ctx, tool, args, out)
	var e *kit.Error
	if !errors.As(err, &e) || !e.FromTool {
		return err
	}
	known := *e
	switch {
	case toolNotFound.MatchString(e.Message):
		known.Class = kit.ErrNotFound
	case toolIsDraft.MatchString(e.Message):
		known.Class, known.Reason = kit.ErrInvalidInput, "the message is a draft; use the google.draft operations for it"
	default:
		return err
	}
	return &known
}

// Both are anchored at the start: some sentences of Google's go on with text from the call.
var (
	toolNotFound = regexp.MustCompile(`^(Requested entity was not found|The requested (draft|event|calendar) could not be found|Item not found: )`)
	toolIsDraft  = regexp.MustCompile(`^I can't use this email message because it's a draft`)
)
