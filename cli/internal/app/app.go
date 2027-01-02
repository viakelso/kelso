// Package app is the kelso CLI: command dispatch, global flags, output and exit codes. Run is the whole program, so
// tests run it in process against a fake gateway.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/catalogcache"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/resolve"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// Version is set at build time.
var Version = "0.0.0-dev"

// Env is everything the program touches outside itself.
type Env struct {
	Args      []string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	StdinTTY  bool
	StdoutTTY bool
	Getenv    func(string) string
	// Environ lists the environment (os.Environ), for KELSO_ACCOUNT_<SERVICE>; nil: none.
	Environ func() []string
	// HTTPClient sends every request (TLS roots, timeouts). nil: a default client.
	HTTPClient *http.Client
	Now        func() time.Time
	Sleep      kelso.Sleeper
	// OpenURL opens a URL in the user's browser; nil when there is none.
	OpenURL func(string) error
	// ReadSecret reads a secret from the terminal without echo and returns when ctx ends; nil reads Stdin.
	ReadSecret func(ctx context.Context, prompt string) ([]byte, error)
	// Keystore overrides the DPoP key store (tests).
	Keystore config.Keystore
	// Resolver chooses the profile, folder entry and view of a command (cli/internal/resolve). nil, or a
	// *profile.Resolver, resolves from the user config (config.toml and profiles/; cli/internal/profile), with this
	// run's notices and connection listing; another resolver (tests) is used as it is.
	Resolver resolve.Resolver
	// Getwd returns the working directory; nil: os.Getwd.
	Getwd func() (string, error)
	// machine is the machine that `kelso browser` sets a worker up on; nil: this one (tests give another).
	machine    machine
	mcpClients mcpClientCommands
}

// Run runs one kelso command and returns its exit code.
func Run(ctx context.Context, env Env) int {
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Sleep == nil {
		env.Sleep = kelso.SleepContext
	}
	if env.Stdin == nil {
		env.Stdin = strings.NewReader("")
	}
	inv := &invocation{env: env, stdin: argv.NewOnce(env.Stdin), ctx: ctx}
	err := inv.run(ctx)
	if done, rerr := inv.recordedResult(err); done {
		err = rerr
	}
	inv.persistRotation()
	if err == nil {
		inv.noticeEndingAccesses(ctx)
		return clierr.ExitOK
	}
	var ex exitStatus
	if errors.As(err, &ex) {
		return int(ex)
	}
	if errors.Is(err, config.ErrPermissions) {
		err = configError(err)
	}
	e := clierr.From(err)
	inv.addNext(e)
	inv.addContinue(e)
	inv.printError(e)
	return e.Exit
}

// exitStatus ends a command with a code after it printed its own result (approval pending, a denied decision).
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit %d", int(e)) }

// invocation is one run.
type invocation struct {
	env     Env
	cmd     *command
	res     *argv.Result
	mode    output.Mode
	fields  []string
	sess    *session
	secrets []string // values to mask in anything printed
	// stdin is the command's standard input, which one argument at most reads.
	stdin *argv.Once
	// resolved is the profile, folder entry and view of the command (resolution runs once, when needed).
	resolved *resolve.Resolved
	// cache is the catalog of the profile and view.
	cache *catalogcache.Cache
	// call describes the op call being made, for the `next` commands of its errors.
	call *opCall
	// ownCall is set while the command waits on the approval of a call it made itself (op, raw or vendor tool):
	// the result is then printed as the unheld call's would be.
	ownCall bool
	// loginNote is said before a device sign-in asks for its confirmation, once nothing refuses the login any more.
	loginNote string
	// reading is the read of all pages the command makes (--all, kelso continue).
	reading *allRead
	// ctx is the run's context; local is the profile resolution without the view (resolved is the one with it),
	// conns each profile's connections once listed, by its directory (profiles.go).
	ctx   context.Context
	local *resolve.Resolved
	conns map[string][]resolve.Connection
	// services narrows the view to these services (kelso mcp --services; resolve.Args.Services).
	services []string
	// setupMode is the open setup mode that covers this CLI, once a change needing a step-up found it
	// (inSetupMode): the change went without one.
	setupMode *api.SetupMode
}

// Global flags, accepted by every command.
// Their fields start with "_", like every flag that is not an op input field, so no input field can collide with them.
var globalFlags = []argv.Flag{
	{Name: "json", Field: "_json", Kind: argv.Bool, Help: "print JSON (the default when stdout is not a terminal)"},
	{Name: "fields", Field: "_fields", Kind: argv.List, Help: "keep only these fields (dot paths, comma-separated)"},
	{Name: "help", Field: "_help", Short: "h", Kind: argv.Bool, Help: "show help for the command"},
	{Name: "plain", Field: "_plain", Kind: argv.Bool, Help: "print tab-separated values without headers"},
	{Name: "profile", Field: "_profile", Kind: argv.String, Help: "the profile to use (else KELSO_PROFILE, the folder's, the default)"},
	{Name: "folder", Field: "_folder", Kind: argv.String, Help: "resolve as if run in this directory (else KELSO_FOLDER, the working directory)"},
	{Name: "propose", Field: "_propose", Kind: argv.Bool, Help: "record the admin changes the command would make, for `kelso admin propose`, instead of making them (admin:propose)"},
}

// valueGlobals are the global flags that take a value, which may stand before the command words.
var valueGlobals = map[string]bool{"--fields": true, "--profile": true, "--folder": true}

// reserved are flag names op commands can't use for input fields: the globals and the op-call flags.
var reserved = map[string]bool{"json": true, "fields": true, "help": true, "h": true, "input": true,
	"connection": true, "c": true, "dry-run": true, "wait": true, "timeout": true, "idempotency-key": true,
	"account": true, "envelope": true, "plain": true, "profile": true, "folder": true, "propose": true}

func (inv *invocation) run(ctx context.Context) error {
	args := inv.env.Args
	cmd, rest := findCommand(args)
	if cmd == nil {
		if len(rest) == 0 || isHelpOnly(rest) {
			return inv.printHelp(nil)
		}
		if strings.HasPrefix(rest[0], "-") && !isHelpOnly(rest[:1]) {
			if rest[0] == "--version" {
				_, err := fmt.Fprintln(inv.env.Stdout, "kelso", Version)
				return err
			}
		}
		if words, globals, i := leadingWords(args); len(words) > 0 {
			if words[len(words)-1] == "help" && len(words) > 1 {
				words = words[:len(words)-1]
			}
			group := strings.Join(words, " ")
			if subs := commandsUnder(group); len(subs) > 0 {
				if more := args[i:]; !helpBeforeCommand(args) && len(globals)+len(more) > 0 {
					return clierr.Usage(fmt.Sprintf("kelso %s is no command by itself: name the one you want before its flags; `kelso %s --help` lists them", group, group))
				}
				return inv.printGroup(group, subs)
			}
			if len(words) > 1 && len(commandsUnder(words[0])) > 0 {
				return clierr.Usage(fmt.Sprintf("unknown command %q; `kelso %s --help` lists the ones under it", output.Clean(strings.Join(words, " ")), words[0]))
			}
		}
		// Not a built-in command: an op command generated from the catalog.
		return inv.runOpCommand(ctx, args)
	}
	inv.cmd = cmd
	res, err := argv.ParseWith(cmd.spec, globalFlags, rest, inv.parseOptions())
	if err != nil {
		if helpRequested(rest) {
			return inv.printHelp(cmd)
		}
		if cmd.missing != "" && strings.HasPrefix(clierr.From(err).Message, "missing <") {
			return clierr.New("usage", clierr.ExitUsage, clierr.From(err).Message, cmd.missing)
		}
		return err
	}
	if inv.setGlobals(res) {
		return inv.printHelp(cmd)
	}
	return inv.outsideSetupMode(cmd.run(ctx, inv))
}

// setGlobals applies the global flags and reports whether help was asked for.
func (inv *invocation) setGlobals(res *argv.Result) (help bool) {
	inv.res = res
	inv.mode = output.ModeFor(inv.flag("_json"), inv.env.Getenv, inv.env.StdoutTTY)
	if inv.flag("_plain") && !inv.flag("_json") {
		inv.mode = output.Plain
	}
	if res.Set["_fields"] {
		inv.fields, _ = res.Values["_fields"].([]string)
	}
	return inv.flag("_help")
}

func isHelpOnly(args []string) bool {
	return len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help")
}

func helpRequested(args []string) bool {
	for _, a := range args {
		if a == "--help" || a == "-h" {
			return true
		}
	}
	return false
}

// helpBeforeCommand is helpRequested without what follows --, which is a command of its own.
func helpBeforeCommand(args []string) bool {
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[:i]
	}
	return helpRequested(args)
}

// str returns a string flag or argument. Only values set by flags count: an --input object can't set a CLI flag.
func (inv *invocation) str(name string) string {
	if v, ok := inv.res.Values[name].(string); ok && inv.res.Set[name] {
		return v
	}
	if v, ok := inv.res.Args[name].(string); ok {
		return v
	}
	return ""
}

func (inv *invocation) flag(name string) bool {
	b, _ := inv.res.Values[name].(bool)
	return b && inv.res.Set[name]
}

// opInput is the input object of an op call: the --input object with every input-field flag merged over it.
func (inv *invocation) opInput() map[string]any {
	input := map[string]any{}
	for k, v := range inv.res.Input {
		input[k] = v
	}
	for k := range inv.res.Set {
		if !strings.HasPrefix(k, "_") {
			input[k] = inv.res.Values[k]
		}
	}
	return input
}

// print writes a result in the chosen mode.
func (inv *invocation) print(v any, cols []output.Column) error {
	var b strings.Builder
	if err := output.Write(&b, inv.mode, v, cols, inv.fields); err != nil {
		return err
	}
	_, err := io.WriteString(inv.env.Stdout, clierr.Mask(b.String(), inv.secrets...))
	return err
}

// note writes a human line to stderr (never stdout, which carries results).
// Every string argument is cleaned of escapes and control characters whatever the streams are (stderr is often a
// terminal when stdout is not); the format string is the CLI's own and keeps its line breaks.
func (inv *invocation) note(format string, a ...any) {
	args := make([]any, len(a))
	for i, v := range a {
		args[i] = v
		if rv := reflect.ValueOf(v); rv.IsValid() && rv.Kind() == reflect.String {
			args[i] = output.Clean(rv.String())
		} else if e, ok := v.(error); ok {
			args[i] = output.Clean(e.Error())
		}
	}
	_, _ = fmt.Fprintln(inv.env.Stderr, clierr.Mask(fmt.Sprintf(format, args...), inv.secrets...))
}

func (inv *invocation) printError(e *clierr.Error) {
	if inv.sess != nil {
		inv.secrets = append(inv.secrets, inv.sess.knownSecrets()...)
	}
	e.Message = clierr.Mask(e.Message, inv.secrets...)
	e.Detail = clierr.Mask(e.Detail, inv.secrets...)
	for i, n := range e.Next {
		for j, a := range n {
			e.Next[i][j] = clierr.Mask(a, inv.secrets...)
		}
	}
	if inv.mode == output.JSON || !inv.env.StdoutTTY {
		b, _ := json.Marshal(map[string]any{"error": e})
		_, _ = fmt.Fprintln(inv.env.Stderr, string(output.EscapeJSON(b)))
		return
	}
	if len(e.Choices) > 0 || len(e.Next) > 0 {
		inv.printChoices(e)
		return
	}
	msg := "kelso: " + output.Clean(e.Message)
	if e.Detail != "" {
		msg += " (" + output.Clean(e.Detail) + ")"
	}
	_, _ = fmt.Fprintln(inv.env.Stderr, msg)
	for _, pe := range e.Errors {
		_, _ = fmt.Fprintf(inv.env.Stderr, "  %s: %s\n", output.Clean(pe.Path), output.Clean(pe.Message))
	}
	if e.Hint != "" {
		_, _ = fmt.Fprintln(inv.env.Stderr, "hint: "+e.Hint)
	}
}

// printChoices prints an error with choices or next commands as 24 Examples shows it:
//
//	error account_ambiguous: github.issue.get can run on 2 accounts; name one
//	  github@work  octo-work  (github-work, shared)
//	next: kelso github@work issue get owner=acme name=api number=412
//	      kelso account default github work --folder ~/src/api
func (inv *invocation) printChoices(e *clierr.Error) {
	var b strings.Builder
	fmt.Fprintf(&b, "error %s: %s\n", output.Clean(e.Code), output.Clean(e.Message))
	rows := make([][]string, 0, len(e.Choices))
	for _, c := range e.Choices {
		var extra []string
		if _, name, ok := strings.Cut(c.Ref, "@"); c.Label != "" && (!ok || name != c.Label) && c.Ref != c.Label {
			extra = append(extra, c.Label)
		}
		if c.ID != "" && !strings.HasSuffix(c.Ref, "@"+c.ID) {
			extra = append(extra, c.ID)
		}
		row := []string{output.Clean(c.Ref), output.Clean(accountText(c.Identity, c.Kind))}
		if len(extra) > 0 {
			row = append(row, "("+output.Clean(strings.Join(extra, ", "))+")")
		}
		rows = append(rows, row)
	}
	writeAligned(&b, "  ", rows)
	for i, n := range e.Next {
		lead := "      "
		if i == 0 {
			lead = "next: "
		}
		b.WriteString(lead + output.Clean(clierr.ShellQuote(n)) + "\n")
	}
	if len(e.Next) == 0 && e.Hint != "" {
		b.WriteString("hint: " + e.Hint + "\n")
	}
	_, _ = io.WriteString(inv.env.Stderr, b.String())
}

// writeAligned writes rows with their columns aligned (two spaces apart), each line after indent.
func writeAligned(b *strings.Builder, indent string, rows [][]string) {
	widths := map[int]int{}
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], len([]rune(c)))
		}
	}
	for _, r := range rows {
		line := indent
		for i, c := range r {
			line += c
			if i < len(r)-1 {
				line += strings.Repeat(" ", widths[i]-len([]rune(c))+2)
			}
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
}

// command is a built-in command.
type command struct {
	name     string // words, e.g. "approvals list"
	summary  string
	details  string // prose shown only in this command's help
	missing  string // the hint when a required argument is missing, for one a person has to look up
	usage    string // arguments after the command name when -- carries a command of its own
	examples []string
	spec     argv.Spec
	run      func(context.Context, *invocation) error
}

var commands []*command

func register(c *command) { commands = append(commands, c) }

// findCommand returns the built-in command named by the longest prefix of leading words, and the arguments after it.
// Global flags before the command words are allowed.
func findCommand(args []string) (*command, []string) {
	words, globals, i := leadingWords(args)
	for n := len(words); n > 0; n-- {
		name := strings.Join(words[:n], " ")
		for _, c := range commands {
			if c.name == name {
				rest := append(append([]string(nil), globals...), words[n:]...)
				return c, append(rest, args[i:]...)
			}
		}
	}
	if len(words) == 0 {
		return nil, globals
	}
	return nil, args
}

// leadingWords splits args at i, the first flag that isn't a global one, into the words and the global flags before it.
func leadingWords(args []string) (words, globals []string, i int) {
	for ; i < len(args); i++ {
		a := args[i]
		if a == "--json" || a == "--help" || a == "-h" || a == "--plain" || a == "--propose" {
			globals = append(globals, a)
			continue
		}
		if name, _, _ := strings.Cut(a, "="); valueGlobals[name] {
			globals = append(globals, a)
			if valueGlobals[a] && i+1 < len(args) {
				i++
				globals = append(globals, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			break
		}
		words = append(words, a)
	}
	return words, globals, i
}

// commandsUnder are the commands whose names begin with the words of group, by name.
func commandsUnder(group string) []*command {
	var subs []*command
	for _, c := range commands {
		if strings.HasPrefix(c.name, group+" ") {
			subs = append(subs, c)
		}
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].name < subs[j].name })
	return subs
}

func listCommands(group string, subs []*command) string {
	var b strings.Builder
	b.WriteString("Commands under kelso " + group + ":\n")
	for _, c := range subs {
		fmt.Fprintf(&b, "  %-24s %s\n", c.name, c.summary)
	}
	return b.String()
}

// printGroup is the help for words that begin commands and are none themselves (kelso browser).
func (inv *invocation) printGroup(group string, subs []*command) error {
	_, err := io.WriteString(inv.env.Stdout, listCommands(group, subs)+"\nkelso "+subs[0].name+" --help shows one of them with its flags.\n")
	return err
}

func (inv *invocation) printHelp(cmd *command) error {
	w := inv.env.Stdout
	if cmd == nil {
		var b strings.Builder
		b.WriteString("kelso: the kelso gateway from the command line\n\nUsage:\n  kelso <command> [flags]\n  kelso <connector> <noun> <verb> [flags]   (ops, from the catalog)\n\nStart:\n")
		fmt.Fprintf(&b, "  %s\n", loginLineHint)
		b.WriteString("  kelso connections list\n  kelso call github.user.get   a first call, with a GitHub account; kelso ops list shows the others\n  kelso agent pair --help      give an agent a login of its own\n\nCommands:\n")
		sorted := append([]*command(nil), commands...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })
		for _, c := range sorted {
			fmt.Fprintf(&b, "  %-24s %s\n", c.name, c.summary)
		}
		b.WriteString("\nGlobal flags:\n")
		for _, f := range globalFlags {
			fmt.Fprintf(&b, "  --%-22s %s\n", f.Name, f.Help)
		}
		b.WriteString("\nExit codes: 0 ok, 1 other, 2 invalid input, 3 not found, 4 denied, 5 approval pending, 6 unknown outcome, 7 retry later\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	help := commandHelp(cmd.name, cmd.summary, cmd.spec, cmd.examples, cmd.usage)
	if cmd.details != "" {
		help += "\n" + cmd.details + "\n"
	}
	// A command that is also the first words of others (kelso mcp: the stdio server; kelso mcp tools, call, pin)
	// names them, so its help isn't the only way to find them.
	if subs := commandsUnder(cmd.name); len(subs) > 0 {
		help += "\n" + listCommands(cmd.name, subs)
	}
	_, err := io.WriteString(w, help)
	return err
}

func commandHelp(name, summary string, spec argv.Spec, examples []string, usage string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nUsage:\n  kelso %s", summary, name)
	if usage != "" {
		fmt.Fprintf(&b, " %s\n", usage)
	} else {
		for _, a := range spec.Args {
			switch {
			case a.Variadic:
				fmt.Fprintf(&b, " <%s>...", a.Name)
			case a.Required:
				fmt.Fprintf(&b, " <%s>", a.Name)
			default:
				fmt.Fprintf(&b, " [%s]", a.Name)
			}
		}
		b.WriteString(" [flags]\n")
	}
	if len(spec.Flags) > 0 || spec.Input {
		b.WriteString("\nFlags:\n")
		for _, f := range spec.Flags {
			fmt.Fprintf(&b, "  %s\n", flagUsage(f))
		}
		if spec.Input {
			b.WriteString("  --input JSON|-|@file        the whole input as a JSON object; flags override its fields\n")
		}
	}
	if len(examples) > 0 {
		b.WriteString("\nExamples:\n")
		for _, e := range examples {
			fmt.Fprintf(&b, "  %s\n", e)
		}
	}
	return b.String()
}

func flagUsage(f argv.Flag) string {
	s := "--" + f.Name
	switch {
	case len(f.Values) > 0:
		s += " " + strings.Join(f.Values, "|")
	case f.Kind == argv.Int || f.Kind == argv.Number:
		s += " N"
	case f.Kind == argv.List || f.Kind == argv.IntList:
		s += " A,B"
	case f.Kind == argv.Each:
		s += " VALUE"
	case f.Kind == argv.JSON:
		s += " JSON"
	case f.Kind == argv.String:
		s += " VALUE"
	}
	if f.Short != "" {
		s = "-" + f.Short + ", " + s
	}
	pad := 28 - len(s)
	if pad < 2 {
		pad = 2
	}
	s += strings.Repeat(" ", pad) + f.Help
	if f.Required {
		s += " (required)"
	}
	return s
}
