package termout

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlainLayout(t *testing.T) {
	var b bytes.Buffer
	p := Plain(&b)
	p.Section("Gateway")
	p.Fields("identity", "kelso-gw:abc", "skipped", "", "workspace", "wsp_1")
	p.Section("Enrol the owner")
	p.Copy("Open", "https://gw.example/enrol")
	p.Copy("Code", "ABCD-EFGH")
	p.Note("valid until 12:00 UTC")
	p.Warn("keep %s", "it")
	p.Section("Join")
	p.Copy("Run", "kelso-broker join")
	p.Section("Next")
	want := "Gateway\n  identity   kelso-gw:abc\n  workspace  wsp_1\n\nEnrol the owner\nOpen\n\n    https://gw.example/enrol\n\nCode\n\n    ABCD-EFGH\n\nvalid until 12:00 UTC\n! keep it\n\nJoin\nRun\n\n    kelso-broker join\n\nNext\n"
	if b.String() != want || p.Err() != nil {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

// A value to copy is always one line, alone: a line break in it can't make a second line that looks like output.
func TestCopyIsOneLine(t *testing.T) {
	var b bytes.Buffer
	Plain(&b).Copy("Value", "a\nb")
	if strings.Count(b.String(), "\n") != 4 || !strings.Contains(b.String(), `    "a\nb"`) {
		t.Fatalf("%q", b.String())
	}
}

// A file, /dev/null or a buffer is not a terminal, so no escape codes reach logs or pipes, NO_COLOR or not.
func TestNoColourOffATerminal(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	for _, w := range []*os.File{f, null} {
		if IsTerminal(w) || Colour(w) {
			t.Fatalf("%s taken for a terminal", w.Name())
		}
	}
	if IsTerminal(&bytes.Buffer{}) {
		t.Fatal("a buffer")
	}
	p := New(f)
	p.Section("S")
	p.Copy("V", "x")
	b, _ := os.ReadFile(f.Name())
	if bytes.Contains(b, []byte("\x1b")) {
		t.Fatalf("escape codes in a file: %q", b)
	}
}

func TestColourHonoursNoColorAndDumb(t *testing.T) {
	p := &Printer{w: &bytes.Buffer{}, colour: true, first: true}
	if p.style(bold, "x") != bold+"x"+reset || p.style(bold, "") != "" {
		t.Fatal("style")
	}
	// Colour needs a terminal first; the environment checks are exercised on what it reads.
	t.Setenv("NO_COLOR", "1")
	if Colour(os.Stdout) {
		t.Fatal("NO_COLOR set")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if Colour(os.Stdout) {
		t.Fatal("TERM=dumb")
	}
}
