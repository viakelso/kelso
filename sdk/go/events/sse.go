package events

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// MaxFrameBytes bounds one server-sent event (all its lines together) and one line. A larger frame ends the stream
// with ErrFrameTooLarge rather than growing without bound on a hostile or broken server.
const MaxFrameBytes = 16 << 20

// ErrFrameTooLarge is returned for a server-sent event larger than MaxFrameBytes.
var ErrFrameTooLarge = errors.New("events: server-sent event larger than the limit")

// frame is one dispatched server-sent event (WHATWG HTML, "Interpreting an event stream").
type frame struct {
	event string // "message" when the frame named none
	data  string
	id    string
	hasID bool // the frame set id (possibly to "")
}

// sseReader parses a text/event-stream. It accepts LF, CRLF and CR line ends, skips comments, ignores unknown
// fields and "retry" (the consumer has its own backoff), and never panics on any input.
type sseReader struct {
	r    *bufio.Reader
	line bytes.Buffer
	max  int
	// pendingCR is set after a CR line end: a directly following LF belongs to it.
	pendingCR bool
}

func newSSEReader(r io.Reader, max int) *sseReader {
	if max <= 0 {
		max = MaxFrameBytes
	}
	return &sseReader{r: bufio.NewReaderSize(r, 32<<10), max: max}
}

// readLine returns the next line without its line end. At the end of the input it returns io.EOF, also for a last
// line without a line end (an incomplete line is never dispatched).
func (s *sseReader) readLine() ([]byte, error) {
	s.line.Reset()
	for {
		b, err := s.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			return nil, err
		}
		if s.pendingCR {
			s.pendingCR = false
			if b == '\n' {
				continue
			}
		}
		switch b {
		case '\n':
			return s.line.Bytes(), nil
		case '\r':
			s.pendingCR = true
			return s.line.Bytes(), nil
		}
		if s.line.Len() >= s.max {
			return nil, ErrFrameTooLarge
		}
		s.line.WriteByte(b)
	}
}

// next returns the next frame that carries data. Frames with no data line are dropped whole, id included. Unlike a
// browser's EventSource, an id applies only to the frame that carries it: the gateway sends one on every event, and
// a frame without one has hasID false.
func (s *sseReader) next() (frame, error) {
	var (
		f       frame
		data    bytes.Buffer
		hasData bool
		size    int
	)
	for {
		line, err := s.readLine()
		if err != nil {
			return frame{}, err
		}
		if len(line) == 0 {
			if !hasData {
				f = frame{}
				size = 0
				continue
			}
			f.data = data.String()
			if f.event == "" {
				f.event = "message"
			}
			return f, nil
		}
		size += len(line) + 1
		if size > s.max {
			return frame{}, ErrFrameTooLarge
		}
		if line[0] == ':' {
			continue // a comment: heartbeats
		}
		name, value := line, []byte(nil)
		if i := bytes.IndexByte(line, ':'); i >= 0 {
			name, value = line[:i], line[i+1:]
			if len(value) > 0 && value[0] == ' ' {
				value = value[1:]
			}
		}
		switch string(name) {
		case "event":
			f.event = string(value)
		case "data":
			if hasData {
				data.WriteByte('\n')
			}
			data.Write(value)
			hasData = true
		case "id":
			if bytes.IndexByte(value, 0) < 0 {
				f.id, f.hasID = string(value), true
			}
		}
	}
}
