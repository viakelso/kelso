package events

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func readAll(t *testing.T, in string, max int) ([]frame, error) {
	t.Helper()
	r := newSSEReader(strings.NewReader(in), max)
	var out []frame
	for {
		f, err := r.next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
		out = append(out, f)
	}
}

func TestSSEFrames(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want []frame
	}{
		{"gateway event", "id: cur_a\nevent: event\ndata: {\"id\":1}\n\n",
			[]frame{{event: "event", data: `{"id":1}`, id: "cur_a", hasID: true}}},
		{"crlf", "id: cur_a\r\nevent: event\r\ndata: x\r\n\r\n", []frame{{event: "event", data: "x", id: "cur_a", hasID: true}}},
		{"bare cr", "event: event\rdata: x\r\r", []frame{{event: "event", data: "x"}}},
		{"comments and retry are skipped", ": stream\nretry: 3000\n\n: heartbeat\n\nevent: replaced\ndata: {}\n\n",
			[]frame{{event: "replaced", data: "{}"}}},
		{"multi-line data", "data: a\ndata: b\ndata\n\n", []frame{{event: "message", data: "a\nb\n"}}},
		{"no space after colon", "event:event\ndata:x\n\n", []frame{{event: "event", data: "x"}}},
		{"only the first space is stripped", "data:  x\n\n", []frame{{event: "message", data: " x"}}},
		{"unknown fields ignored", "foo: bar\ndata: x\n\n", []frame{{event: "message", data: "x"}}},
		{"id with NUL ignored", "id: a\x00b\ndata: x\n\n", []frame{{event: "message", data: "x"}}},
		{"empty id is set", "id\ndata: x\n\n", []frame{{event: "message", data: "x", hasID: true}}},
		{"a frame without data is not dispatched", "event: event\n\ndata: x\n\n", []frame{{event: "message", data: "x"}}},
		{"an incomplete last frame is dropped", "data: x\n\ndata: y\n", []frame{{event: "message", data: "x"}}},
		{"an incomplete last line is dropped", "data: x\n\ndata: y", []frame{{event: "message", data: "x"}}},
		{"empty", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readAll(t, tc.in, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d frames %+v, want %+v", len(got), got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("frame %d: got %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestSSEBounds(t *testing.T) {
	for _, in := range []string{
		"data: " + strings.Repeat("x", 100) + "\n\n",                     // one long line
		strings.Repeat("data: "+strings.Repeat("x", 20)+"\n", 10) + "\n", // many lines
		strings.Repeat(": "+strings.Repeat("x", 20)+"\n", 10) + "data: x\n\n",
	} {
		if _, err := readAll(t, in, 64); !errors.Is(err, ErrFrameTooLarge) {
			t.Errorf("%q…: got %v, want ErrFrameTooLarge", in[:10], err)
		}
	}
	// A stream of heartbeats has no frame to grow: blank lines reset the size.
	if _, err := readAll(t, strings.Repeat(": heartbeat\n\n", 100), 64); err != nil {
		t.Fatal(err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("cut") }

func TestSSEReadErrorPassesThrough(t *testing.T) {
	_, err := newSSEReader(failingReader{}, 0).next()
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("got %v", err)
	}
}

// FuzzSSE: the parser never panics, never returns a frame larger than its bound, and every frame it returns has
// an event name.
func FuzzSSE(f *testing.F) {
	for _, s := range []string{
		"id: cur_a\nevent: event\ndata: {}\n\n", ": hb\n\n", "data\r\n\r\n", "\r\r\n\n", "id: \x00\ndata: x\n\n",
		"event: error\ndata: {\"code\":\"subscription_gone\"}\n\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		r := newSSEReader(strings.NewReader(string(in)), 256)
		for i := 0; i < len(in)+1; i++ {
			fr, err := r.next()
			if err != nil {
				return
			}
			if fr.event == "" || len(fr.data) > 256 || len(fr.id) > 256 {
				t.Fatalf("frame %+v", fr)
			}
		}
	})
}
