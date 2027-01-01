package mcpclient

import (
	"bufio"
	"io"
	"strings"
	"sync/atomic"
)

const maxEventStreamBytes int64 = 1 << 30

// eventStream reads one event at a time: a question must reach the person while the original tool response is
// still open. Comments and buffered bytes count too; pausing never starts a fresh response allowance.
type eventStream struct {
	body    io.ReadCloser
	scan    *bufio.Scanner
	read    atomic.Int64
	limit   atomic.Int64
	ended   bool
	started bool
}

func newEventStream(body io.ReadCloser, limit int64) (*eventStream, error) {
	if limit <= 0 || limit > maxEventStreamBytes {
		return nil, streamLimit()
	}
	stream := &eventStream{body: body}
	stream.limit.Store(limit)
	stream.scan = bufio.NewScanner(stream)
	stream.scan.Split(eventLines())
	stream.scan.Buffer(make([]byte, 4096), int(limit+1))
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
	read := s.read.Add(int64(n))
	if read > s.limit.Load() {
		return 0, streamLimit()
	}
	return n, err
}

func (s *eventStream) next() ([]byte, error) {
	if s.ended {
		return nil, io.EOF
	}
	var data []string
	for s.scan.Scan() {
		line := s.scan.Text()
		if !s.started {
			s.started = true
			line = strings.TrimPrefix(line, "\ufeff")
		}
		if line == "" {
			if joined := strings.Join(data, "\n"); joined != "" {
				return []byte(joined), nil
			}
			data = nil
			continue
		}
		if value, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(value, " "))
		} else if line == "data" {
			data = append(data, "")
		}
	}
	s.ended = true
	if err := s.scan.Err(); err != nil {
		return nil, err
	}
	if joined := strings.Join(data, "\n"); joined != "" {
		return []byte(joined), nil
	}
	return nil, io.EOF
}

func (s *eventStream) Close() error { return s.body.Close() }

// A CR ends its line immediately: waiting for another byte would hold a CR-only question until its answer.
func eventLines() bufio.SplitFunc {
	skipLF := false
	return func(data []byte, atEOF bool) (int, []byte, error) {
		prefix := 0
		if skipLF {
			if len(data) == 0 && !atEOF {
				return 0, nil, nil
			}
			skipLF = false
			if len(data) > 0 && data[0] == '\n' {
				prefix = 1
				data = data[1:]
			}
		}
		for i, b := range data {
			switch b {
			case '\n':
				return prefix + i + 1, data[:i], nil
			case '\r':
				skipLF = true
				return prefix + i + 1, data[:i], nil
			}
		}
		if atEOF && len(data) > 0 {
			return prefix + len(data), data, nil
		}
		return prefix, nil, nil
	}
}
