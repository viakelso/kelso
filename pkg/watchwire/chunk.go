package watchwire

import (
	"encoding/binary"
	"errors"
)

// Framing over the tunnel (tunnel.proto, WatchBatch.chunks). The tunnel reads messages of at most 128 KiB, far below
// MaxBatchBytes, so a batch whose frame would exceed MaxInlineBytes travels as a header and chunks.
const (
	MaxInlineBytes = 64 << 10 // a WatchBatch frame with its pages inline is at most this (proto size)
	ChunkBytes     = 64 << 10 // data per WatchBatchChunk
	// MaxEncodedBytes bounds EncodePages' output for a batch within the bounds: a count and a length per page.
	MaxEncodedBytes = 4 + MaxPages*4 + MaxBatchBytes
	// MaxChunks bounds WatchBatch.chunks.
	MaxChunks = (MaxEncodedBytes + ChunkBytes - 1) / ChunkBytes
)

// ErrChunking is returned for chunks that don't make up a batch.
var ErrChunking = errors.New("watchwire: broken batch chunking")

// EncodePages encodes pages for chunking: a u32 count, then each page as a u32 length and its bytes (big endian).
// It refuses pages beyond the bounds.
func EncodePages(pages [][]byte) ([]byte, error) {
	if err := CheckBatch(nil, pages); err != nil {
		return nil, err
	}
	n := 4
	for _, p := range pages {
		n += 4 + len(p)
	}
	out := make([]byte, 0, n)
	out = binary.BigEndian.AppendUint32(out, uint32(len(pages))) //nolint:gosec // G115: at most MaxPages
	for _, p := range pages {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p))) //nolint:gosec // G115: at most MaxPageBytes
		out = append(out, p...)
	}
	return out, nil
}

// DecodePages is EncodePages' inverse. It refuses trailing bytes, truncation and anything beyond the bounds.
func DecodePages(b []byte) ([][]byte, error) {
	if len(b) < 4 || len(b) > MaxEncodedBytes {
		return nil, ErrChunking
	}
	n := binary.BigEndian.Uint32(b)
	if n > MaxPages {
		return nil, ErrTooLarge
	}
	b = b[4:]
	pages := make([][]byte, 0, n)
	for range n {
		if len(b) < 4 {
			return nil, ErrChunking
		}
		l := binary.BigEndian.Uint32(b)
		b = b[4:]
		if l > MaxPageBytes {
			return nil, ErrTooLarge
		}
		if uint64(len(b)) < uint64(l) {
			return nil, ErrChunking
		}
		pages = append(pages, b[:l:l])
		b = b[l:]
	}
	if len(b) != 0 {
		return nil, ErrChunking
	}
	if err := CheckBatch(nil, pages); err != nil {
		return nil, err
	}
	return pages, nil
}

// Split cuts an encoding into chunks of at most ChunkBytes (at least one chunk).
func Split(enc []byte) [][]byte {
	var out [][]byte
	for len(enc) > ChunkBytes {
		out = append(out, enc[:ChunkBytes:ChunkBytes])
		enc = enc[ChunkBytes:]
	}
	return append(out, enc)
}

// Assembly collects the chunks of one batch, in order. It is not safe for concurrent use.
type Assembly struct {
	want uint32
	next uint32
	buf  []byte
}

// NewAssembly starts an assembly of chunks chunks (1..MaxChunks).
func NewAssembly(chunks uint32) (*Assembly, error) {
	if chunks == 0 || chunks > MaxChunks {
		return nil, ErrChunking
	}
	return &Assembly{want: chunks}, nil
}

// Add appends the chunk at index; chunks must come in order, each at most ChunkBytes, and every chunk but the last
// exactly ChunkBytes. It returns the pages when the last chunk arrived.
func (a *Assembly) Add(index uint32, data []byte) (pages [][]byte, done bool, err error) {
	if index != a.next || index >= a.want || len(data) > ChunkBytes || len(data) == 0 && a.want > 1 ||
		index < a.want-1 && len(data) != ChunkBytes || len(a.buf)+len(data) > MaxEncodedBytes {
		return nil, false, ErrChunking
	}
	a.buf = append(a.buf, data...)
	a.next++
	if a.next < a.want {
		return nil, false, nil
	}
	pages, err = DecodePages(a.buf)
	a.buf = nil
	return pages, err == nil, err
}
