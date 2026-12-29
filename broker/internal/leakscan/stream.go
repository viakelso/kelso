package leakscan

// Streaming leak scan for file steps (docs/design/25-files.md#streaming).
//
// A file is scanned as it streams, in chunks, and a hit fails the download (secret_in_file) instead of rewriting
// bytes: kelso can't edit a file's bytes safely. Stream keeps the last L − 1 bytes of the data seen so far back,
// where L is the length of the longest form it looks for, so a form split across two chunks is still found before
// any byte of it is released: an occurrence that ends in the new chunk starts at most L − 1 bytes before it, inside
// the kept tail.
//
// The scan is best-effort for files: compressed containers (PDF FlateDecode streams, OOXML, PNG) can hide an echo.
// The real control is that file routes are fixed and reach only declared hosts.

import (
	"bytes"
	"slices"
)

// Stream is a streaming leak scan over one file step's body. It is not safe for concurrent use.
type Stream struct {
	forms [][]byte
	keep  int
	tail  []byte
	hits  int
}

// NewStream returns a streaming scan for every form of every secret (Forms); with b64 it also looks for the forms
// a secret takes inside base64 text in a JSON string (B64Forms), for json_base64 file steps.
func NewStream(secrets [][]byte, b64 bool) *Stream {
	forms := allForms(secrets)
	if b64 {
		forms = mergeForms(forms, b64Forms(secrets))
	}
	keep := 0
	for _, f := range forms {
		keep = max(keep, len(f)-1)
	}
	return &Stream{forms: forms, keep: keep}
}

// Push scans p after the kept tail and returns the bytes that are now safe to release: all of the data seen so
// far except the last L − 1 bytes. On a hit it returns nil and true, and the stream releases nothing more. The
// returned slice is the Stream's own and valid until the next call.
func (s *Stream) Push(p []byte) ([]byte, bool) {
	if s.hits > 0 {
		return nil, true
	}
	buf := append(s.tail, p...)
	if s.scan(buf) {
		return nil, true
	}
	if len(buf) <= s.keep {
		s.tail = buf
		return nil, false
	}
	cut := len(buf) - s.keep
	out := bytes.Clone(buf[:cut])
	s.tail = append(buf[:0], buf[cut:]...)
	return out, false
}

// Flush returns the kept tail at the end of the body (already scanned by Push), or nil after a hit.
func (s *Stream) Flush() []byte {
	if s.hits > 0 {
		return nil
	}
	out := s.tail
	s.tail = nil
	return out
}

// Hits is the number of places a form was found (overlapping forms count once; counted at the first hit, where
// the scan stops).
func (s *Stream) Hits() int { return s.hits }

func (s *Stream) scan(buf []byte) bool {
	s.hits += countRegions(buf, s.forms)
	return s.hits > 0
}

// countRegions counts the places in b that hold a form: overlapping matches (a full base64 form contains its
// unpadded core, a form may contain another secret's) count once, so receipts count leaks, not forms.
func countRegions(b []byte, forms [][]byte) int {
	type span struct{ from, to int }
	var spans []span
	for _, f := range forms {
		if len(f) == 0 {
			continue
		}
		for off := 0; ; {
			i := bytes.Index(b[off:], f)
			if i < 0 {
				break
			}
			spans = append(spans, span{off + i, off + i + len(f)})
			off += i + 1
		}
	}
	slices.SortFunc(spans, func(x, y span) int { return x.from - y.from })
	n, end := 0, -1
	for _, sp := range spans {
		if sp.from >= end {
			n++
		}
		end = max(end, sp.to)
	}
	return n
}

// Contains reports whether b holds any form of any secret, and in how many places (the Location scan of a
// redirect: 25 Following redirects, step 3).
func Contains(secrets [][]byte, b []byte) int {
	return countRegions(b, allForms(secrets))
}

// mergeForms returns a's forms followed by those of b not in a, longest first.
func mergeForms(a, b [][]byte) [][]byte {
	seen := make(map[string]bool, len(a))
	for _, f := range a {
		seen[string(f)] = true
	}
	for _, f := range b {
		if !seen[string(f)] {
			seen[string(f)] = true
			a = append(a, f)
		}
	}
	return sortLongestFirst(a)
}
