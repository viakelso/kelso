package app

import (
	"context"
	"io"
	"testing"
	"time"
)

// In the keyboard form Enter alone doesn't answer a question that has no option chosen in advance.
func TestFormChoosesNothingInAdvance(t *testing.T) {
	for _, tc := range []struct {
		keys     string
		selected int
		want     int
		answered bool
	}{
		{"\r", noneSelected, 0, false},
		{"\x1b[B\r", noneSelected, 0, true},
		{"\r", 1, 1, true},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		in, keys := io.Pipe()
		go func() { _, _ = io.WriteString(keys, tc.keys) }()
		got, err := (&formPrompter{ctx: ctx, in: in, out: io.Discard}).one("Which?", []choice{{label: "a"}, {label: "b"}}, tc.selected)
		if (err == nil) != tc.answered || tc.answered && got != tc.want {
			t.Errorf("%q with %d chosen: %d, %v", tc.keys, tc.selected, got, err)
		}
		cancel()
		_ = keys.Close()
	}
}
