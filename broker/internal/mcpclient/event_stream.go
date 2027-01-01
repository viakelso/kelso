package mcpclient

import (
	"bufio"
	"bytes"
	"io"
	"sync/atomic"
)

const maxEventStreamBytes int64 = 1 << 30

// eventStream reads one event at a time: a question must reach the person while the original tool response is
// still open. Comments and buffered bytes count too; pausing never starts a fresh response allowance.
type eventStream struct {
	body     io.ReadCloser
	in       *bufio.Reader
	read     atomic.Int64
	limit    atomic.Int64
	maxEvent int // 0: only limit bounds an event; set while a person decides, when many streams wait at once
	started  bool
	skipLF   bool
}

func newEventStream(body io.ReadCloser, limit int64) (*eventStream, error) {
	if limit <= 0 || limit > maxEventStreamBytes {
		return nil, streamLimit()
	}
	stream := &eventStream{body: body}
	stream.limit.Store(limit)
	stream.in = bufio.NewReader(stream)
	return stream, nil
}

func streamLimit() error {
	return &Error{Sent: true, ResponseLimit: true, Reason: "mcp_response_max_bytes exceeded"}
}

func (s *eventStream) Read(p []byte) (int, error) {
	left := s.limit.Load() - s.read.Load()
	if left < 0 {
		return 0, streamLimit()
	}
	if int64(len(p)) > left+1 {
		p = p[:left+1]
	}
	n, err := s.body.Read(p)
	if s.read.Add(int64(n)) > s.limit.Load() {
		return 0, streamLimit()
	}
	return n, err
}

// next returns the data of the next event that has any. The last one may end with the stream.
func (s *eventStream) next() ([]byte, error) {
	var line, data []byte
	fields := 0
	for {
		b, err := s.in.ReadByte()
		if err == nil && s.skipLF {
			s.skipLF = false
			if b == '\n' {
				continue
			}
		}
		if err == nil && b != '\n' && b != '\r' {
			if s.maxEvent > 0 && len(line)+len(data) >= s.maxEvent {
				return nil, streamLimit()
			}
			line = append(line, b)
			continue
		}
		if err != nil && err != io.EOF {
			return nil, err
		}
		// A CR ends its line at once: waiting for an LF would hold a CR-only question until its answer.
		s.skipLF = b == '\r'
		if !s.started {
			s.started = true
			line = bytes.TrimPrefix(line, []byte("\ufeff"))
		}
		if value, ok := bytes.CutPrefix(line, []byte("data:")); ok || string(line) == "data" {
			if fields++; fields > 1 {
				data = append(data, '\n')
			}
			if ok {
				data = append(data, bytes.TrimPrefix(value, []byte(" "))...)
			}
		}
		if len(line) == 0 || err != nil {
			if len(data) > 0 {
				return data, nil
			}
			if err != nil {
				return nil, err
			}
			data, fields = nil, 0
		}
		line = line[:0]
	}
}

func (s *eventStream) Close() error { return s.body.Close() }
