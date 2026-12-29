package ceiling

// File steps at step 6 (docs/design/25-files.md#grant-and-verification and #streaming).
//
// CheckFiles is the static part: the connection's ceiling allows files, the grant's decoded cap lim.maxb is within
// the effective file cap (the smaller of the ceiling's max_file_bytes, the manifest's files.max_bytes and 100 MiB),
// and its redirects lim.redir within the manifest's files.max_hops. A file step also needs a connection that
// allows at least two concurrent requests: a download holds its slot for minutes, and one slot must always remain
// for calls.
//
// AcquireStream is the dynamic part: streaming executions get their own sub-limits so they can't starve calls. At
// most max(1, concurrency − 1) streams run on one connection, at most StreamsPerRoot per chain root and at most
// half the broker's in-flight cap in all. A stream over a sub-limit waits for a slot (up to the caller's context),
// before it takes the connection's concurrency slot, so a waiting download never holds a slot calls need.

import (
	"context"
	"sync"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// StreamsPerRoot is the most streaming executions one chain root runs at once.
const StreamsPerRoot = 2

// MinFileConcurrency is the smallest connection concurrency on which file steps run: one slot for the download and
// one that always remains for calls.
const MinFileConcurrency = 2

// CheckFiles checks a file step (a grant with xfer) against the connection's ceiling and its manifest m. Grants
// without xfer pass. Errors are *grant.Error with code ceiling_denied; the reason names the field, never a value.
// A file step without lim.maxb passes here and is refused at step 8 (xfer_mismatch).
func CheckFiles(rec brokerlocal.ConnectionRecord, m *manifest.Manifest, g grant.Grant) error {
	if g.Act.Xfer == "" {
		return nil
	}
	if g.Act.Xfer == grant.XferUpload {
		return checkUpload(rec, m, g)
	}
	c := rec.Ceiling
	switch {
	case !brokerlocal.FilesAllowRead(c):
		return denied("files")
	case c.Rate.Concurrency < MinFileConcurrency:
		return denied("files need a concurrency of at least 2")
	case m == nil || m.Files == nil:
		return denied("files (the manifest declares none)")
	}
	maxb, redir, ok := grant.FileLimits(g)
	if !ok {
		return nil
	}
	if err := brokerlocal.CheckFileStep(c, m.FileMaxBytes(), m.FileMaxHops(), maxb, redir); err != nil {
		if err == brokerlocal.ErrFilesDenied { //nolint:errorlint // sentinel returned unwrapped
			return denied("files")
		}
		return denied("max_file_bytes or max_hops")
	}
	return nil
}

// checkUpload is CheckFiles for an upload step (25 Grant and broker): files allow, a connection with room for
// a stream, and each file within the smallest of max_file_bytes, the manifest's files.max_upload_bytes and 100 MiB.
func checkUpload(rec brokerlocal.ConnectionRecord, m *manifest.Manifest, g grant.Grant) error {
	c := rec.Ceiling
	switch {
	case !brokerlocal.FilesAllowUpload(c):
		return denied("files (uploads need allow)")
	case c.Rate.Concurrency < MinFileConcurrency:
		return denied("files need a concurrency of at least 2")
	case m == nil:
		return denied("files (no manifest)")
	case g.Act.Up == nil:
		return nil // step 8 refuses it (xfer_mismatch)
	}
	limit := uint64(m.FileMaxUploadBytes()) //nolint:gosec // G115: at most 100 MiB
	if c.MaxFileBytes != nil {
		limit = min(limit, *c.MaxFileBytes)
	}
	for _, sg := range g.Act.Up.Segments() { // every file of the step, each within the limit
		if sg.File && sg.Size > min(limit, brokerlocal.MaxFileBytes) {
			return denied("max_file_bytes")
		}
	}
	return nil
}

// StreamsPerConnection is the most streaming executions a connection with the given concurrency runs at once.
func StreamsPerConnection(concurrency uint) uint { return max(1, concurrency-min(concurrency, 1)) }

// streams is the Limiter's streaming state (the zero value is ready).
type streams struct {
	mu      sync.Mutex
	conns   map[string]uint
	roots   map[string]uint
	total   uint
	changed chan struct{} // closed and replaced on every release
}

// AcquireStream takes a streaming slot for connection con and chain root root, waiting while a sub-limit is full,
// until ctx ends; then it refuses with rate_limited (a *grant.Error) and takes nothing. The returned release is
// safe to call more than once. The broker-wide sub-limit is half the Limiter's in-flight cap (at least 1).
func (l *Limiter) AcquireStream(ctx context.Context, con, root string, concurrency uint) (func(), error) {
	s := &l.streams
	for {
		l.mu.Lock()
		total := max(1, l.maxInflight/2)
		l.mu.Unlock()
		s.mu.Lock()
		if s.conns == nil {
			s.conns, s.roots = map[string]uint{}, map[string]uint{}
		}
		if s.changed == nil {
			s.changed = make(chan struct{})
		}
		if s.total < total && s.conns[con] < StreamsPerConnection(concurrency) && s.roots[root] < StreamsPerRoot {
			s.total++
			s.conns[con]++
			s.roots[root]++
			s.mu.Unlock()
			var once sync.Once
			return func() { once.Do(func() { s.release(con, root) }) }, nil
		}
		wait := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, limited("streaming downloads")
		case <-wait:
		}
	}
}

func (s *streams) release(con, root string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.conns[con]--; s.conns[con] == 0 {
		delete(s.conns, con)
	}
	if s.roots[root]--; s.roots[root] == 0 {
		delete(s.roots, root)
	}
	close(s.changed)
	s.changed = make(chan struct{})
}

// Streams returns the number of streaming slots held (tests, Health).
func (l *Limiter) Streams() uint {
	l.streams.mu.Lock()
	defer l.streams.mu.Unlock()
	return l.streams.total
}

// JoinCreationCap is the creation cap a broker writes when it is first set up (`kelso-broker join`) since file support:
// the default cap with files: read and a 25 MiB file cap (25 Decisions). Connections created over the tunnel
// are clipped to it, so they can download; a cap written before file support has no files and its connections can't.
func JoinCreationCap() brokerlocal.Ceiling {
	c := brokerlocal.DefaultCreationCap()
	n := uint64(grant.DefaultFileBytes)
	c.Files, c.MaxFileBytes = brokerlocal.TierRead, &n
	return c
}
