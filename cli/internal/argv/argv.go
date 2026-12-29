// Package argv parses kelso command lines against a flag spec. The rules:
//
//   - `--flag value` and `--flag=value`; flag names are kebab-case and map to snake_case input fields;
//   - booleans never take the next word as their value; `--no-x` sets x to false; `--x=false` works too;
//   - numbers are checked; lists take repeated flags and comma-separated values; JSON flags take a JSON value;
//     the word `null` sets a nullable field to null;
//   - `--input JSON`, `--input -` (stdin) or `--input @file` supplies a whole JSON object; flags override its fields;
//     a file is read through Options.ReadFile (the CLI's file-read rule), stdin at most once per command (Once);
//   - global flags may appear anywhere;
//   - an unknown flag, a missing value, a stray argument or a malformed number is a usage error before anything is
//     sent.
package argv

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Kind is the value type of a flag.
type Kind int

// Flag kinds.
const (
	String Kind = iota
	Bool
	Int
	Number
	List    // []string; repeated or comma-separated
	IntList // []int64
	JSON    // any JSON value
	// Each is []string, one value per use of the flag, never split: name=value pairs whose value may hold a comma
	// (a GraphQL variable's JSON, a header).
	Each
)

// Flag describes one flag.
type Flag struct {
	Name     string   // kebab-case, without dashes
	Field    string   // input field it sets; Name with dashes as underscores when empty
	Kind     Kind     //
	Short    string   // one-letter alias, optional
	Values   []string // allowed values (enum), optional
	Nullable bool     // accepts the word null
	Help     string
	Required bool
}

// FieldName returns the input field the flag sets.
func (f Flag) FieldName() string {
	if f.Field != "" {
		return f.Field
	}
	return strings.ReplaceAll(f.Name, "-", "_")
}

// Arg is a positional argument.
type Arg struct {
	Name     string
	Required bool
	Variadic bool // takes every remaining positional
}

// Spec is what one command accepts.
type Spec struct {
	Flags []Flag
	Args  []Arg
	// Input allows --input to supply a JSON object.
	Input bool
}

// Result is a parsed command line.
type Result struct {
	// Values holds flag values by field name, merged over --input.
	Values map[string]any
	// Set lists the field names set by flags (not by --input).
	Set map[string]bool
	// Args holds positional values by argument name; a variadic argument holds []string.
	Args map[string]any
	// Input is the object --input supplied, before flags were merged over it (nil without --input).
	Input map[string]any
}

// UsageError is a command-line error. Its message names flags and arguments, never values.
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

func usage(format string, a ...any) error { return &UsageError{Msg: fmt.Sprintf(format, a...)} }

// maxInput bounds --input documents.
const maxInput = 4 << 20

// Options are what Parse reads besides the arguments.
type Options struct {
	// Stdin is the command's standard input, read at most once (`--input -`, and the items' `@=-`).
	Stdin *Once
	// ReadFile reads the file of `--input @path` (and of the items' `@=` forms). nil reads it directly. The CLI passes
	// its file-read rule (cli/internal/filegate); its errors are returned as they are.
	ReadFile func(path string) ([]byte, error)
	// Stage stages the file of `key@=path` (or stdin for `key@=-`) on a field whose schema is marked x-kelso
	// stage, and returns the field's value ({"stage": "stg_…"}). nil makes such an item a usage error.
	Stage func(key, path string) (map[string]any, error)
}

// Stream hands standard input to the argument named by as a reader, under the same once-per-command rule as
// Read; the reader is not limited (an upload's stage has its own cap).
func (o *Once) Stream(by string) (io.Reader, error) {
	if o == nil || o.r == nil {
		return nil, usage("%s: no standard input", by)
	}
	if o.by != "" {
		return nil, usage("standard input is read at most once: %s and %s both read it", o.by, by)
	}
	o.by = by
	return o.r, nil
}

// Parse parses args (everything after the command words) against spec and the global flags. stdin is read only for
// `--input -`.
func Parse(spec Spec, globals []Flag, args []string, stdin io.Reader) (*Result, error) {
	return ParseWith(spec, globals, args, Options{Stdin: NewOnce(stdin)})
}

// ParseWith is Parse with the file and stdin readers given.
func ParseWith(spec Spec, globals []Flag, args []string, opt Options) (*Result, error) {
	byName := map[string]Flag{}
	// A command's own flag replaces a global flag of the same name (a command may give --folder its own meaning).
	own := map[string]bool{}
	for _, f := range spec.Flags {
		if own[f.Name] {
			return nil, fmt.Errorf("argv: duplicate flag --%s in spec", f.Name)
		}
		own[f.Name] = true
		if f.Short != "" {
			own[f.Short] = true
		}
	}
	for _, f := range globals {
		if own[f.Name] {
			continue
		}
		byName[f.Name] = f
		if f.Short != "" && !own[f.Short] {
			byName[f.Short] = f
		}
	}
	for _, f := range spec.Flags {
		byName[f.Name] = f
		if f.Short != "" {
			byName[f.Short] = f
		}
	}
	res := &Result{Values: map[string]any{}, Set: map[string]bool{}, Args: map[string]any{}}
	var input map[string]any
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" || isNegativeNumber(a) {
			pos = append(pos, a)
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "--") && len(name) != 1 {
			return nil, usage("unknown flag %s (long flags take two dashes)", safeFlag(a))
		}
		if name == "input" && spec.Input {
			if !hasVal {
				if i+1 < len(args) {
					val = args[i+1]
					i++
				} else {
					return nil, usage("--input needs a value: JSON, - for stdin or @file")
				}
			}
			m, err := readInput(val, opt)
			if err != nil {
				return nil, err
			}
			input = m
			res.Input = m
			continue
		}
		f, ok := byName[name]
		negated := false
		if !ok && strings.HasPrefix(name, "no-") {
			if g, ok2 := byName[strings.TrimPrefix(name, "no-")]; ok2 && g.Kind == Bool {
				f, ok, negated = g, true, true
			}
		}
		if !ok {
			return nil, usage("unknown flag --%s", safeName(name))
		}
		if f.Kind == Bool {
			b := !negated
			if hasVal {
				if negated {
					return nil, usage("--no-%s takes no value", f.Name)
				}
				pb, err := strconv.ParseBool(val)
				if err != nil {
					return nil, usage("--%s takes true or false", f.Name)
				}
				b = pb
			}
			res.Values[f.FieldName()] = b
			res.Set[f.FieldName()] = true
			continue
		}
		if negated {
			return nil, usage("--no-%s: only boolean flags can be negated", f.Name)
		}
		if !hasVal {
			if i+1 < len(args) {
				val = args[i+1]
				i++
			} else {
				return nil, usage("--%s needs a value", f.Name)
			}
		}
		if err := set(res, f, val); err != nil {
			return nil, err
		}
	}
	if err := bindArgs(res, spec.Args, pos); err != nil {
		return nil, err
	}
	for k, v := range input {
		if !res.Set[k] {
			res.Values[k] = v
		}
	}
	for _, f := range spec.Flags {
		if _, ok := res.Values[f.FieldName()]; f.Required && !ok {
			return nil, usage("--%s is required", f.Name)
		}
	}
	return res, nil
}

func set(res *Result, f Flag, val string) error {
	field := f.FieldName()
	if f.Nullable && val == "null" {
		res.Values[field] = nil
		res.Set[field] = true
		return nil
	}
	switch f.Kind {
	case String:
		if len(f.Values) > 0 && !contains(f.Values, val) {
			return usage("--%s must be one of %s", f.Name, strings.Join(f.Values, "|"))
		}
		res.Values[field] = val
	case Int:
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return usage("--%s takes a whole number", f.Name)
		}
		res.Values[field] = n
	case Number:
		n, err := strconv.ParseFloat(val, 64)
		if err != nil {
			return usage("--%s takes a number", f.Name)
		}
		res.Values[field] = n
	case List:
		// A list given empty is the empty list (it clears), not absent; a value that looks like a flag is a flag whose
		// list was left out (--amr-any --no-browser), not a list.
		if strings.HasPrefix(val, "--") {
			return usage("--%s takes a comma-separated list; %q looks like a flag (give \"\" for an empty list)", f.Name, val)
		}
		cur, _ := res.Values[field].([]string)
		if cur == nil {
			cur = []string{}
		}
		for _, p := range strings.Split(val, ",") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			if len(f.Values) > 0 && !contains(f.Values, p) {
				return usage("--%s values must be among %s", f.Name, strings.Join(f.Values, "|"))
			}
			cur = append(cur, p)
		}
		res.Values[field] = cur
	case Each:
		cur, _ := res.Values[field].([]string)
		res.Values[field] = append(cur, val)
	case IntList:
		cur, _ := res.Values[field].([]int64)
		for _, p := range strings.Split(val, ",") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			n, err := strconv.ParseInt(p, 10, 64)
			if err != nil {
				return usage("--%s takes whole numbers", f.Name)
			}
			cur = append(cur, n)
		}
		res.Values[field] = cur
	case JSON:
		var v any
		if err := json.Unmarshal([]byte(val), &v); err != nil {
			return usage("--%s takes a JSON value", f.Name)
		}
		res.Values[field] = v
	default:
		return usage("--%s: unsupported flag kind", f.Name)
	}
	res.Set[field] = true
	return nil
}

func bindArgs(res *Result, specs []Arg, pos []string) error {
	i := 0
	for _, a := range specs {
		if a.Variadic {
			rest := append([]string(nil), pos[i:]...)
			if a.Required && len(rest) == 0 {
				return usage("missing <%s>", a.Name)
			}
			res.Args[a.Name] = rest
			i = len(pos)
			continue
		}
		if i >= len(pos) {
			if a.Required {
				return usage("missing <%s>", a.Name)
			}
			continue
		}
		res.Args[a.Name] = pos[i]
		i++
	}
	if i < len(pos) {
		return usage("unexpected argument (%d extra)", len(pos)-i)
	}
	return nil
}

func readInput(val string, opt Options) (map[string]any, error) {
	var raw []byte
	switch {
	case val == "-":
		b, err := opt.Stdin.Read("--input -")
		if err != nil {
			return nil, err
		}
		raw = b
	case strings.HasPrefix(val, "@"):
		b, err := opt.readFile("--input @file", val[1:])
		if err != nil {
			return nil, err
		}
		raw = b
	default:
		raw = []byte(val)
	}
	if len(raw) > maxInput {
		return nil, usage("--input is larger than %d bytes", maxInput)
	}
	var m map[string]any
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if err := d.Decode(&m); err != nil || m == nil {
		return nil, usage("--input must be a JSON object")
	}
	if d.More() {
		return nil, usage("--input must be a single JSON object")
	}
	return m, nil
}

// readFile reads a file the command line names, through ReadFile when set. what names the argument in errors.
func (o Options) readFile(what, path string) ([]byte, error) {
	if path == "" {
		return nil, usage("%s: the file name is empty", what)
	}
	if o.ReadFile != nil {
		b, err := o.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(b) > maxInput {
			return nil, usage("%s: the file is larger than %d bytes", what, maxInput)
		}
		return b, nil
	}
	b, err := readFileLimited(path)
	if err != nil {
		return nil, usage("%s: cannot read the file", what)
	}
	return b, nil
}

// Once is a command's standard input, which only one argument may read.
type Once struct {
	r  io.Reader
	by string
}

// NewOnce wraps r; nil is a command without standard input.
func NewOnce(r io.Reader) *Once { return &Once{r: r} }

// Read reads all of standard input for the argument named by. A second reader is a usage error naming both.
func (o *Once) Read(by string) ([]byte, error) {
	if o == nil || o.r == nil {
		return nil, usage("%s: no standard input", by)
	}
	if o.by != "" {
		return nil, usage("standard input is read at most once: %s and %s both read it", o.by, by)
	}
	o.by = by
	b, err := io.ReadAll(io.LimitReader(o.r, maxInput+1))
	if err != nil {
		return nil, usage("%s: cannot read standard input", by)
	}
	if len(b) > maxInput {
		return nil, usage("%s: standard input is larger than %d bytes", by, maxInput)
	}
	return b, nil
}

func readFileLimited(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file on their own command line
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInput {
		return nil, errors.New("too large")
	}
	return b, nil
}

func contains(vs []string, v string) bool {
	for _, x := range vs {
		if x == v {
			return true
		}
	}
	return false
}

func isNegativeNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil && strings.HasPrefix(s, "-")
}

// safeName keeps an unknown flag name printable and short: a flag can be a pasted secret by mistake.
func safeName(s string) string {
	if len(s) > 32 {
		return s[:8] + "…"
	}
	for _, r := range s {
		if r != '-' && r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return "(unprintable)"
		}
	}
	return s
}

func safeFlag(s string) string { return "-" + safeName(strings.TrimLeft(s, "-")) }

// Kebab converts a snake_case or camelCase field name to a kebab-case flag name.
func Kebab(field string) string {
	var b strings.Builder
	for i, r := range field {
		switch {
		case r == '_':
			b.WriteByte('-')
		case r >= 'A' && r <= 'Z':
			if i > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r + ('a' - 'A'))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
