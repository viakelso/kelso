package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"charm.land/huh/v2"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
)

// Questions a person answers (34 Terminals, plain prompts and no prompts): the keyboard form on a terminal (huh,
// the Charm form library), plain numbered prompts where a form can't draw (TERM=dumb, output not a terminal,
// KELSO_PROMPTS=plain), none without a terminal. Prompts go to standard error; standard output carries results.

// choice is one option of a question.
type choice struct {
	label  string // what is chosen, e.g. github@work
	detail string // what helps choose it, e.g. the identity
}

// prompter asks questions. Each returns errCancelled when the person cancels or the input ends.
type prompter interface {
	multi(title string, opts []choice, selected []int) ([]int, error)
	// one has the option selected chosen in advance; with noneSelected an empty answer asks again.
	one(title string, opts []choice, selected int) (int, error)
	text(title, def string, check func(string) error) (string, error)
	yes(title string, def bool) (bool, error)
}

const noneSelected = -1

// errCancelled ends a command a person stopped; nothing it would have changed is changed.
var errCancelled = clierr.New("cancelled", clierr.ExitDenied, "cancelled; nothing changed", "")

// prompterFor is the prompter of this run, nil when no questions may be asked (no terminal, or --yes).
func (inv *invocation) prompterFor(ctx context.Context, noPrompts bool) prompter {
	if noPrompts || !inv.env.StdinTTY {
		return nil
	}
	if inv.env.Getenv("KELSO_PROMPTS") == "plain" || inv.env.Getenv("TERM") == "dumb" || !inv.env.StdoutTTY {
		return &plainPrompter{ctx: ctx, in: &lineReader{r: inv.env.Stdin}, out: inv.env.Stderr}
	}
	return &formPrompter{ctx: ctx, in: inv.env.Stdin, out: inv.env.Stderr}
}

// ---- plain prompts ------------------------------------------------------------------------------------------------

// lineReader reads one line at a time from standard input, never ahead of it, so answers typed ahead or piped in
// all reach their questions.
type lineReader struct {
	r   io.Reader
	buf []byte
}

// line returns the next line without its end; io.EOF when the input has ended.
func (l *lineReader) line() (string, error) {
	var one [1]byte
	l.buf = l.buf[:0]
	for {
		n, err := l.r.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				return strings.TrimRight(string(l.buf), "\r"), nil
			}
			l.buf = append(l.buf, one[0])
			if len(l.buf) > maxAnswer {
				return "", clierr.Usage("an answer is longer than 4 KiB")
			}
		}
		if errors.Is(err, io.EOF) {
			if len(l.buf) > 0 {
				return string(l.buf), nil
			}
			return "", io.EOF
		}
		if err != nil {
			return "", err
		}
	}
}

// maxAnswer bounds one typed answer (the longest the CLI asks for is a 500-character note).
const maxAnswer = 4 << 10

type plainPrompter struct {
	ctx context.Context
	in  *lineReader
	out io.Writer
}

func (p *plainPrompter) ask(prompt string) (string, error) {
	_, _ = fmt.Fprint(p.out, prompt)
	type res struct {
		s   string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		s, err := p.in.line()
		ch <- res{s, err}
	}()
	select {
	case r := <-ch:
		if errors.Is(r.err, io.EOF) {
			_, _ = fmt.Fprintln(p.out)
			return "", errCancelled
		}
		return strings.TrimSpace(r.s), r.err
	case <-p.ctx.Done():
		return "", errCancelled
	}
}

func (p *plainPrompter) list(title string, opts []choice, marks func(int) string) {
	var b strings.Builder
	b.WriteString("\n" + output.Clean(title) + "\n")
	rows := make([][]string, len(opts))
	for i, o := range opts {
		rows[i] = []string{fmt.Sprintf("%d)", i+1), marks(i), output.Clean(o.label), output.Clean(o.detail)}
	}
	writeAligned(&b, "  ", rows)
	_, _ = io.WriteString(p.out, b.String())
}

// numbers parses "1,3" (or "1 3") into 0-based indexes within n.
func numbers(s string, n int) ([]int, error) {
	var out []int
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		i, err := strconv.Atoi(f)
		if err != nil || i < 1 || i > n {
			return nil, fmt.Errorf("%q is not a number from 1 to %d", f, n)
		}
		if !slices.Contains(out, i-1) {
			out = append(out, i-1)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (p *plainPrompter) multi(title string, opts []choice, selected []int) ([]int, error) {
	for {
		p.list(title, opts, func(i int) string {
			if slices.Contains(selected, i) {
				return "[x]"
			}
			return "[ ]"
		})
		a, err := p.ask("Numbers, comma-separated; enter keeps the [x]; none for none: ")
		if err != nil {
			return nil, err
		}
		switch a {
		case "":
			return selected, nil
		case "none":
			return []int{}, nil
		}
		got, err := numbers(a, len(opts))
		if err == nil {
			return got, nil
		}
		_, _ = fmt.Fprintln(p.out, err)
	}
}

func (p *plainPrompter) one(title string, opts []choice, selected int) (int, error) {
	for {
		p.list(title, opts, func(i int) string {
			if i == selected {
				return ">"
			}
			return " "
		})
		prompt := "Number: "
		if selected != noneSelected {
			prompt = fmt.Sprintf("Number (enter: %d): ", selected+1)
		}
		a, err := p.ask(prompt)
		if err != nil {
			return 0, err
		}
		if a == "" && selected != noneSelected {
			return selected, nil
		}
		got, err := numbers(a, len(opts))
		if err == nil && len(got) == 1 {
			return got[0], nil
		}
		_, _ = fmt.Fprintf(p.out, "one number from 1 to %d\n", len(opts))
	}
}

func (p *plainPrompter) text(title, def string, check func(string) error) (string, error) {
	for {
		prompt := output.Clean(title)
		if def != "" {
			prompt += " [" + output.Clean(def) + "]"
		}
		a, err := p.ask(prompt + ": ")
		if err != nil {
			return "", err
		}
		if a == "" {
			a = def
		}
		if check != nil {
			if err := check(a); err != nil {
				_, _ = fmt.Fprintln(p.out, err)
				continue
			}
		}
		return a, nil
	}
}

func (p *plainPrompter) yes(title string, def bool) (bool, error) {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for {
		a, err := p.ask(output.Clean(title) + " " + hint + ": ")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(a) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
	}
}

// ---- the keyboard form -------------------------------------------------------------------------------------------

type formPrompter struct {
	ctx context.Context
	in  io.Reader
	out io.Writer
}

func (f *formPrompter) run(field huh.Field) error {
	err := huh.NewForm(huh.NewGroup(field)).WithInput(f.in).WithOutput(f.out).WithShowHelp(true).RunWithContext(f.ctx)
	if errors.Is(err, huh.ErrUserAborted) || errors.Is(err, context.Canceled) {
		return errCancelled
	}
	return err
}

func optionLabel(o choice) string {
	if o.detail == "" {
		return output.Clean(o.label)
	}
	return output.Clean(o.label) + "  " + output.Clean(o.detail)
}

func (f *formPrompter) multi(title string, opts []choice, selected []int) ([]int, error) {
	var out []int
	options := make([]huh.Option[int], len(opts))
	for i, o := range opts {
		options[i] = huh.NewOption(optionLabel(o), i).Selected(slices.Contains(selected, i))
	}
	err := f.run(huh.NewMultiSelect[int]().Title(output.Clean(title)).Options(options...).Value(&out).Filterable(true))
	slices.Sort(out)
	return out, err
}

func (f *formPrompter) one(title string, opts []choice, selected int) (int, error) {
	out := selected
	options := make([]huh.Option[int], 0, len(opts)+1)
	if selected == noneSelected {
		// The form always has its cursor on an option: this one is no answer.
		options = append(options, huh.NewOption("(choose one)", noneSelected))
	}
	for i, o := range opts {
		options = append(options, huh.NewOption(optionLabel(o), i))
	}
	err := f.run(huh.NewSelect[int]().Title(output.Clean(title)).Options(options...).Value(&out).Validate(func(i int) error {
		if i == noneSelected {
			return errors.New("choose one of the options")
		}
		return nil
	}))
	return out, err
}

func (f *formPrompter) text(title, def string, check func(string) error) (string, error) {
	out := def
	in := huh.NewInput().Title(output.Clean(title)).Value(&out)
	if check != nil {
		in = in.Validate(check)
	}
	err := f.run(in)
	return strings.TrimSpace(out), err
}

func (f *formPrompter) yes(title string, def bool) (bool, error) {
	out := def
	return out, f.run(huh.NewConfirm().Title(output.Clean(title)).Value(&out))
}
