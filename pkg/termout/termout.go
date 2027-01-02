// Package termout is the human output of kelso's host and operator commands (kelso-gateway, kelso-broker, the
// installer's Go steps, the kelso CLI's messages for people): sections with a title, label and value lines, and
// values a person must copy in a block of their own, on a line with nothing else, so a triple-click or a terminal
// selection takes exactly the value. Machines don't parse it: each command that has something to hand over also
// has --json.
//
// Colour and weight are only hints (the text reads the same without them) and appear only when the writer is a
// terminal, NO_COLOR is unset or empty (https://no-color.org) and TERM isn't "dumb". Terminal detection is
// golang.org/x/term's, the Go project's own: an ioctl on the descriptor, so /dev/null or a file is never taken
// for a terminal (a character-device check would take /dev/null for one). The escape codes are the four SGR
// attributes used here, written directly; a styling library (lipgloss, fatih/color) would add a dependency tree
// for no more than that.
package termout

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

const (
	reset  = "\x1b[0m"
	bold   = "\x1b[1m"
	dim    = "\x1b[2m"
	cyan   = "\x1b[36m"
	yellow = "\x1b[33m"
)

// IsTerminal reports whether w is a terminal.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// Width is the number of columns of the terminal w, or 0 when it isn't known.
func Width(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok {
		return 0
	}
	columns, _, err := term.GetSize(int(f.Fd()))
	if err != nil {
		return 0
	}
	return columns
}

// Colour reports whether output to w may use colour: a terminal, NO_COLOR unset or empty, TERM not "dumb".
func Colour(w io.Writer) bool {
	return IsTerminal(w) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

// Printer writes human output to one writer. Errors of the writer are kept: Err returns the first.
type Printer struct {
	w      io.Writer
	colour bool
	first  bool // nothing written yet: a section starts without a blank line
	blank  bool // the output ends with a blank line: a section doesn't add another
	err    error
}

// New returns a Printer for w, with colour when Colour(w).
func New(w io.Writer) *Printer { return &Printer{w: w, colour: Colour(w), first: true} }

// Plain returns a Printer that never uses colour (tests, logs).
func Plain(w io.Writer) *Printer { return &Printer{w: w, first: true} }

// Err returns the first write error.
func (p *Printer) Err() error { return p.err }

func (p *Printer) style(code, s string) string {
	if !p.colour || s == "" {
		return s
	}
	return code + s + reset
}

func (p *Printer) write(s string) {
	if p.err != nil {
		return
	}
	p.first = false
	p.blank = s == "\n" || strings.HasSuffix(s, "\n\n")
	_, p.err = io.WriteString(p.w, s)
}

// Section starts a titled section, after a blank line unless it is the first output.
func (p *Printer) Section(title string) {
	if !p.first && !p.blank {
		p.write("\n")
	}
	p.write(p.style(bold, title) + "\n")
}

// Line writes one line of text.
func (p *Printer) Line(format string, a ...any) { p.write(fmt.Sprintf(format, a...) + "\n") }

// Note writes a line of secondary text (dim on a terminal).
func (p *Printer) Note(format string, a ...any) {
	p.write(p.style(dim, fmt.Sprintf(format, a...)) + "\n")
}

// Warn writes a line that needs attention, marked "!" so it stands out without colour too.
func (p *Printer) Warn(format string, a ...any) {
	p.write(p.style(yellow, "! "+fmt.Sprintf(format, a...)) + "\n")
}

// Fields writes label and value lines with the values aligned, indented by two spaces. Empty values are skipped.
func (p *Printer) Fields(kv ...string) {
	width := 0
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			width = max(width, len(kv[i]))
		}
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			continue
		}
		p.write("  " + kv[i] + strings.Repeat(" ", width-len(kv[i])) + "  " + kv[i+1] + "\n")
	}
}

// Copy writes a value to copy: its label, then the value alone on its own line, indented by four spaces (a
// selection of the line takes the value and the indent, which shells and forms ignore), then a blank line. The
// value is highlighted on a terminal; a value with a line break is refused (written as a quoted string instead), so
// one block is always one line.
func (p *Printer) Copy(label, value string) {
	if strings.ContainsAny(value, "\r\n") {
		value = fmt.Sprintf("%q", value)
	}
	p.write(label + "\n\n")
	p.write("    " + p.style(bold+cyan, value) + "\n\n")
}
