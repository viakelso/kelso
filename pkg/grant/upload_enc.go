package grant

// Encoded file parts (docs/design/25-files.md#grant-and-broker). Some services take a file only as text inside
// the request body: a JSON string (GitHub's and GitLab's repository file APIs) or a MIME part (Gmail's RFC 822
// upload). For those the upload spec's enc names the encoding, and the broker encodes the file part itself as it
// forwards the body: the gateway still streams the staged bytes, the grant still pins their SHA-256 and size, and
// the broker still verifies them before the end of the request. Only the bytes on the wire to the service change,
// and their length is EncodedSize.

import (
	"encoding/base64"
	"errors"
	"io"
)

// EncBase64 encodes the file part as standard base64 (RFC 4648 §4, padded) without line breaks: a JSON string.
const EncBase64 = "base64"

// EncBase64MIME encodes the file part as MIME base64 (RFC 2045 §6.8): standard base64 in lines of 76 characters
// separated by CRLF, with no line break after the last line (the suffix starts with the part's closing CRLF).
const EncBase64MIME = "base64_mime"

// mimeLine is the length of a MIME base64 line.
const mimeLine = 76

// ValidEnc reports whether enc is an encoding upload specs may carry ("" is the raw file).
func ValidEnc(enc string) bool { return enc == "" || enc == EncBase64 || enc == EncBase64MIME }

// EncodedSize is the size of n file bytes as sent under enc.
func EncodedSize(enc string, n uint64) uint64 {
	switch enc {
	case EncBase64:
		return (n + 2) / 3 * 4
	case EncBase64MIME:
		b := (n + 2) / 3 * 4
		if b == 0 {
			return 0
		}
		return b + 2*((b-1)/mimeLine)
	}
	return n
}

// errEncodedTruncated: the body ended inside a part.
var errEncodedTruncated = errors.New("upload body ended early")

// EncodeBody returns a reader of the body as sent: r is the body as streamed (the envelope pieces and the raw files,
// sizes from u), and each file is encoded under its own enc. With no encoding it returns r. An error of r passes
// through unchanged, so a verifying reader's failure still stops the request before its end.
func EncodeBody(r io.Reader, u Upload) io.Reader {
	if !u.Encoded() {
		return r
	}
	segs := u.Segments()
	ends := make([]uint64, len(segs))
	var at uint64
	for i, sg := range segs {
		at += sg.Size
		ends[i] = at
	}
	return &encReader{src: r, segs: segs, ends: ends, total: at, cur: -1}
}

type encReader struct {
	src   io.Reader
	segs  []UploadSegment
	ends  []uint64 // body offset where each segment ends
	total uint64
	cur   int    // the segment being read
	pos   uint64 // raw bytes read from src
	carry []byte // file bytes not yet encoded (fewer than 3, or the tail of the file)
	col   int    // characters on the current MIME line
	out   []byte // encoded bytes not yet returned
	err   error
	buf   [48 << 10]byte
}

func (e *encReader) Read(p []byte) (int, error) {
	for len(e.out) == 0 {
		if e.err != nil {
			return 0, e.err
		}
		e.fill()
	}
	n := copy(p, e.out)
	e.out = e.out[n:]
	return n, nil
}

// fill reads the next piece of src and appends what it encodes to out, or sets err.
func (e *encReader) fill() {
	if e.pos >= e.total {
		// Nothing more is expected: pass on what src says at its end (EOF, or a verification failure).
		var one [1]byte
		n, err := e.src.Read(one[:])
		switch {
		case n > 0:
			e.out = append(e.out, one[:n]...) // more bytes than the spec: the verifier upstream fails on them
		case err != nil:
			e.err = err
		}
		return
	}
	i := 0
	for e.ends[i] <= e.pos {
		i++
	}
	if i != e.cur {
		e.cur, e.col = i, 0 // a file's MIME lines start with the file
		e.carry = e.carry[:0]
	}
	sg, end := e.segs[i], e.ends[i]
	n, err := e.src.Read(e.buf[:min(uint64(len(e.buf)), end-e.pos)])
	b := e.buf[:n]
	if sg.File && sg.Enc != "" {
		e.carry = append(e.carry, b...)
		last := e.pos+uint64(n) == end //nolint:gosec // G115: n ≥ 0
		k := len(e.carry)
		if !last {
			k -= k % 3
		}
		e.encode(sg.Enc, e.carry[:k])
		e.carry = append(e.carry[:0], e.carry[k:]...)
	} else {
		e.out = append(e.out, b...)
	}
	e.pos += uint64(n) //nolint:gosec // G115: n ≥ 0
	if err != nil {
		if errors.Is(err, io.EOF) && e.pos < e.total {
			err = errEncodedTruncated
		}
		if !errors.Is(err, io.EOF) || len(e.out) == 0 {
			e.err = err
		}
	}
}

// encode appends the encoding of b (a multiple of 3 bytes, or the file's last bytes) under enc to out.
func (e *encReader) encode(encoding string, b []byte) {
	if len(b) == 0 {
		return
	}
	enc := make([]byte, base64.StdEncoding.EncodedLen(len(b)))
	base64.StdEncoding.Encode(enc, b)
	if encoding != EncBase64MIME {
		e.out = append(e.out, enc...)
		return
	}
	for len(enc) > 0 {
		if e.col == mimeLine {
			e.out = append(e.out, '\r', '\n')
			e.col = 0
		}
		k := min(len(enc), mimeLine-e.col)
		e.out = append(e.out, enc[:k]...)
		e.col += k
		enc = enc[k:]
	}
}
