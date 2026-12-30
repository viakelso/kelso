package kit

import "viakelso.com/kelso/api/problem"

// ContentTagger names content by a keyed value. An op whose caller has to give back which content it saw (the draft
// mail.draft.send is to send) returns a tag instead of a digest: the output is filtered after op code ran, and a plain
// digest would be of content the caller isn't shown. The key belongs to the runtime, which implements ContentTagger on
// its Ctx under a per-workspace key.
type ContentTagger interface {
	// ContentTag returns the tag of content for label on the Ctx's connection: 64 lower-case hex digits.
	ContentTag(label string, content []byte) (string, error)
	// CheckContentTag reports whether tag is content's tag for label on the Ctx's connection, also under a key that
	// was replaced and still checks.
	CheckContentTag(label string, content []byte, tag string) (bool, error)
}

// ErrNoContentTagger: an op that tags content ran on a Ctx that can't.
var ErrNoContentTagger = &CallError{Code: problem.Internal, Reason: "the runtime can't tag content"}

// ContentTag is ctx's ContentTagger.ContentTag; without one it fails with ErrNoContentTagger.
func ContentTag(ctx Ctx, label string, content []byte) (string, error) {
	t, ok := ctx.(ContentTagger)
	if !ok {
		return "", ErrNoContentTagger
	}
	return t.ContentTag(label, content)
}

// CheckContentTag is ctx's ContentTagger.CheckContentTag; without one it fails with ErrNoContentTagger.
func CheckContentTag(ctx Ctx, label string, content []byte, tag string) (bool, error) {
	t, ok := ctx.(ContentTagger)
	if !ok {
		return false, ErrNoContentTagger
	}
	return t.CheckContentTag(label, content, tag)
}
