package google

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
)

// A draft is read in Gmail's raw format (google.draft.raw.get, 1.9.0; google.draft.get until then): the RFC 5322
// message exactly as Gmail would send it. google.draft.send sends those bytes, so it sends exactly what it checked;
// google.draft.raw.get and the previews of send and update read the same bytes as a part tree (parseRawMessage), so
// they show what is sent.

// maxRawParts bounds the parts parseRawMessage reads from one message; a message with more is refused.
const maxRawParts = 200

var errRawMessage = errors.New("google: the raw message doesn't parse")

// parseRawMessage reads an RFC 5322 message into the part tree users.messages.get returns in format full: each
// part's headers as written, its media type, its file name, and its content decoded from the transfer encoding
// (base64url in Body.Data, as Gmail returns it). Part ids follow Gmail's ("" for the message, "0", "1", "1.0"...).
// It is pure and bounded: at most maxPartDepth levels and maxRawParts parts.
func parseRawMessage(raw []byte) (*gmailPart, error) {
	parts := 0
	return readRawPart(bufio.NewReader(bytes.NewReader(raw)), "", 0, &parts)
}

func readRawPart(r *bufio.Reader, id string, depth int, parts *int) (*gmailPart, error) {
	if *parts++; *parts > maxRawParts || depth > maxPartDepth {
		return nil, errRawMessage
	}
	h, err := textproto.NewReader(r).ReadMIMEHeader()
	if err != nil && (!errors.Is(err, io.EOF) || len(h) == 0) {
		return nil, errRawMessage
	}
	return rawPart(h, r, id, depth, parts)
}

func rawPart(h textproto.MIMEHeader, body io.Reader, id string, depth int, parts *int) (*gmailPart, error) {
	for k := range h {
		if !fieldName(k) {
			// RFC 5322's obsolete syntax allows white space before the colon ("Bcc : x"), which Gmail may read as
			// the header it names while textproto keeps it under another name: such a message is refused, so the
			// recipients kelso checks are the ones Gmail sends to.
			return nil, errRawMessage
		}
	}
	p := &gmailPart{PartID: id, Headers: rawHeaders(h)}
	mt, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	switch {
	case h.Get("Content-Type") == "":
		mt = "text/plain"
	case err != nil:
		mt = "application/octet-stream" // as an unreadable type: kept, never read as text
	}
	p.MimeType = mt
	if _, dp, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil && dp["filename"] != "" {
		p.Filename = dp["filename"]
	} else if params["name"] != "" {
		p.Filename = params["name"]
	}
	if strings.HasPrefix(mt, "multipart/") {
		if params["boundary"] == "" {
			return nil, errRawMessage
		}
		mr := multipart.NewReader(body, params["boundary"])
		for i := 0; ; i++ {
			part, err := mr.NextRawPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, errRawMessage
			}
			if *parts++; *parts > maxRawParts || depth+1 > maxPartDepth {
				return nil, errRawMessage
			}
			child, err := rawPart(part.Header, part, childID(id, i), depth+1, parts)
			if err != nil {
				return nil, err
			}
			p.Parts = append(p.Parts, *child)
		}
		return p, nil
	}
	data, err := decodeTransfer(body, h.Get("Content-Transfer-Encoding"))
	if err != nil {
		return nil, errRawMessage
	}
	p.Body = gmailBody{Size: len(data), Data: base64.URLEncoding.EncodeToString(data)}
	return p, nil
}

func childID(parent string, i int) string {
	if parent == "" {
		return strconv.Itoa(i)
	}
	return parent + "." + strconv.Itoa(i)
}

// fieldName reports whether a header name is an RFC 5322 field name: printable US-ASCII except the colon.
func fieldName(k string) bool {
	if k == "" {
		return false
	}
	for i := range len(k) {
		if c := k[i]; c < 33 || c > 126 || c == ':' {
			return false
		}
	}
	return true
}

// rawHeaders lists a part's headers in a stable order (by name, then as written).
func rawHeaders(h textproto.MIMEHeader) []gmailHeader {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	slices.Sort(names)
	var out []gmailHeader
	for _, k := range names {
		for _, v := range h[k] {
			out = append(out, gmailHeader{Name: k, Value: v})
		}
	}
	return out
}

// decodeTransfer decodes a leaf part's content from its Content-Transfer-Encoding.
func decodeTransfer(r io.Reader, enc string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		b, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		s := strings.Join(strings.Fields(string(b)), "")
		if d, err := base64.StdEncoding.DecodeString(s); err == nil {
			return d, nil
		}
		return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	case "quoted-printable":
		return io.ReadAll(quotedprintable.NewReader(r))
	}
	return io.ReadAll(r)
}
