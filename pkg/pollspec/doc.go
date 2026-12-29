// Package pollspec executes a manifest's declarative poll specs (pkg/manifest.WatchSpec; 23 Poll specs, 09 Watch
// specs): it builds each request from the spec's template, the source's canonical arguments and the cursor, walks the
// pages up to the spec's limit, locates the items with their ids and versions, drops the items the source already
// delivered (the bounded seen-set that absorbs the overlap window), and computes the next cursor.
//
// It knows nothing about credentials, fences or receipts: every request goes through a Doer. The broker's Doer runs
// verification steps 5–12 of 06 for each request (broker/internal/watch); the conformance kit's Doer
// talks to a fake service (conformance/watch). So the logic that decides what a poll asks for is the same in the
// broker and in the tests.
//
// Cursor kinds: since (the newest timestamp seen, re-read with the spec's overlap), token (an opaque sync token; an
// expired one restarts from a fresh listing and marks a gap), offset (the last update id + 1), etag (a conditional
// request; 304 is an empty poll). A new etag source, or a new token source without a start request, primes: its
// first listing is not delivered. The stream kind belongs to the stream host and is refused here.
//
// Untrusted input. Response bodies, headers and cursors read back from storage are untrusted: every parser here is
// bounded, never panics (fuzz tests hold this), and refuses what it can't read instead of guessing.
//
// Standard library and pkg only: the broker imports it.
package pollspec
