package system_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The operations documents name only commands and flags that exist: every command named in
// docs/design/16-operations.md, the gateway README, deploy/FRESH-INSTALL.md and the host-compromise runbook is run with
// --help, and must be known and accept every flag the document gives it.
//
// A command is found when it is written with its binary (`kelso-gateway keys export`), runs in a compose service
// (`docker compose run --rm gateway keys export`), or, in a document about one binary, starts a code span with one
// of that binary's top-level commands (`keys export --to-recovery-key` in the gateway README). A bare word that is
// no command of the binary can't be told from prose, so a bare command that doesn't exist at all goes unnoticed;
// its subcommand and flags are still checked.

// opsDoc is a document checked, relative to the repository root, with the binary its bare commands belong to.
type opsDoc struct {
	Path string
	Bare string // "" when the document is about several binaries
}

var opsDocs = []opsDoc{
	{Path: "docs/design/16-operations.md"},
	{Path: "gateway/cmd/kelso-gateway/README.md", Bare: "kelso-gateway"},
	{Path: "deploy/FRESH-INSTALL.md"},
	{Path: "docs/security/host-compromise.md"},
}

// services are the compose services whose image's entrypoint is a kelso binary (deploy/Dockerfile).
var services = map[string]string{"gateway": "kelso-gateway", "broker": "kelso-broker"}

// binaries are the commands a document may name, with the package that builds each. install.sh is the installer.
var binaries = map[string]string{
	"kelso-gateway": "./gateway/cmd/kelso-gateway",
	"kelso-broker":  "./broker/cmd/kelso-broker",
	"kelso":         "./cli/cmd/kelso",
}

// docCommand is one command a document names: the binary, its subcommand words and the flags given to it.
type docCommand struct {
	Binary string
	Words  []string
	Flags  []string
	Where  string // document:line
}

func (c docCommand) String() string { return strings.Join(append([]string{c.Binary}, c.Words...), " ") }

var (
	codeSpan  = regexp.MustCompile("`([^`\n]+)`")
	subWord   = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	flagToken = regexp.MustCompile(`^--?([a-z][a-z0-9-]*)(=.*)?$`)
)

// commandsIn lists the commands named in a Markdown document: in code spans and in fenced code blocks, a token that
// is a binary (or a path ending in one) starts a command; lower-case words up to the first flag or argument are its
// subcommand, and the flags follow until a shell operator ends it. A backslash continues a fenced line. bare maps
// a code span's first word to the binary it is a command of (nil: none).
func commandsIn(name string, doc []byte, bare map[string]string) []docCommand {
	var out []docCommand
	fenced := false
	lines := strings.Split(string(doc), "\n")
	for i := 0; i < len(lines); i++ {
		line, n := lines[i], i+1
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		var texts []string
		spans := false
		if fenced {
			for strings.HasSuffix(strings.TrimSpace(line), `\`) && i+1 < len(lines) {
				i++
				line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), `\`)) + " " + strings.TrimSpace(lines[i])
			}
			if j := strings.Index(line, " #"); j >= 0 {
				line = line[:j]
			}
			// A listing ("init   create the keyring…") ends the command at its column gap.
			if j := strings.Index(strings.TrimLeft(line, " \t"), "  "); j >= 0 {
				line = strings.TrimLeft(line, " \t")[:j]
			}
			texts = []string{line}
		} else {
			for _, m := range codeSpan.FindAllStringSubmatch(line, -1) {
				texts = append(texts, m[1])
			}
			spans = true
		}
		for _, text := range texts {
			b := bare
			if !spans {
				b = nil
			}
			out = append(out, parseCommands(text, fmt.Sprintf("%s:%d", name, n), b)...)
		}
	}
	return out
}

// composeService finds `docker compose run|exec [options] SERVICE` and returns the index of SERVICE when it is a
// kelso service, else -1.
func composeService(toks []string) int {
	valued := []string{"-e", "--env", "-v", "--volume", "-u", "--user", "-w", "--workdir", "--name", "--entrypoint",
		"-p", "--publish", "-l", "--label"}
	for j := 1; j+1 < len(toks); j++ {
		if toks[j-1] != "docker" || toks[j] != "compose" || (toks[j+1] != "run" && toks[j+1] != "exec") {
			continue
		}
		for k := j + 2; k < len(toks); k++ {
			if strings.HasPrefix(toks[k], "-") {
				if slices.Contains(valued, toks[k]) {
					k++ // the option's value
				}
				continue
			}
			if _, ok := services[toks[k]]; ok {
				return k
			}
			return -1
		}
	}
	return -1
}

// parseCommands finds the commands in one line of shell; bare maps a first word to its binary (see commandsIn).
func parseCommands(text, where string, bare map[string]string) []docCommand {
	var out []docCommand
	toks := strings.Fields(text)
	svc := composeService(toks)
	for i := 0; i < len(toks); i++ {
		bin, first := filepath.Base(toks[i]), i+1
		switch {
		case i == svc:
			bin = services[toks[i]]
		case i == 0 && bare[toks[0]] != "" && len(toks) > 1:
			// The word is the command's first subcommand word. A word alone (`keys`, `serve`) is as likely the
			// name of a check or a section as a command, so it isn't taken.
			bin, first = bare[toks[0]], 0
		default:
			if _, ok := binaries[bin]; !ok && bin != "install.sh" {
				continue
			}
			// A command starts the line, follows sudo, sh or a shell operator, or is a path; anything else is an
			// argument (pg_restore -d kelso).
			if i > 0 && !strings.Contains(toks[i], "/") &&
				!slices.Contains([]string{"sudo", "sh", "|", "||", "&&", ";"}, toks[i-1]) {
				continue
			}
			// A directory given to an option is not the command (tar -C /var/lib/kelso, install.sh --dir ~/kelso).
			if i > 0 && slices.Contains([]string{"-C", "--directory", "--dir", "-d"}, toks[i-1]) {
				continue
			}
		}
		c := docCommand{Binary: bin, Where: where}
		words := true
		for i = first; i < len(toks); i++ {
			tok := toks[i]
			if bin == "install.sh" && tok == "|" && i+3 < len(toks) && toks[i+1] == "sh" && toks[i+2] == "-s" &&
				toks[i+3] == "--" {
				i += 3 // curl …/install.sh | sh -s -- FLAGS: the flags are the installer's
				continue
			}
			if slices.Contains([]string{"|", "||", "&&", ";", ">", ">>", "<"}, tok) {
				break
			}
			if m := flagToken.FindStringSubmatch(tok); m != nil {
				words = false
				c.Flags = append(c.Flags, m[1])
				continue
			}
			if words && bin != "install.sh" && subWord.MatchString(tok) {
				c.Words = append(c.Words, tok)
				continue
			}
			words = false // an argument or a flag's value: no subcommand after it
		}
		i-- // the operator (or the next binary) is looked at again
		out = append(out, c)
	}
	return out
}

// checker runs commands' help.
type checker struct {
	root, bin, home string
	help            map[string]string // command line → its help output
}

func (k *checker) run(t *testing.T, name string, args ...string) string {
	t.Helper()
	key := name + " " + strings.Join(args, " ")
	if out, ok := k.help[key]; ok {
		return out
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if name == "install.sh" {
		cmd = exec.CommandContext(ctx, "sh", append([]string{filepath.Join(k.root, "deploy", "install.sh")}, args...)...) // #nosec G204 -- this repository's installer
	} else {
		cmd = exec.CommandContext(ctx, filepath.Join(k.bin, name), args...) // #nosec G204 -- binaries this test built
	}
	cmd.Env = []string{"HOME=" + k.home, "PATH=" + os.Getenv("PATH"), "KELSO_STATE_DIR=" + filepath.Join(k.home, "gw"),
		"KELSO_BROKER_HOME=" + filepath.Join(k.home, "broker"), "KELSO_HOST_ENV_DIR=" + filepath.Join(k.home, "hostenv"),
		"KELSO_CONFIG_DIR=" + filepath.Join(k.home, "cli")}
	cmd.Dir = k.home
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	_ = cmd.Run() // a command's help may exit non-zero (flag.ErrHelp); its output decides
	if ctx.Err() != nil {
		t.Fatalf("%s: no answer within the timeout", key)
	}
	k.help[key] = buf.String()
	return buf.String()
}

// listed reports whether a binary's top-level help lists the subcommand words: a line whose first field is the
// first word and, for two words, whose second field is the second word or one of its "a | b" alternatives.
func listed(help string, words []string) bool {
	for _, line := range strings.Split(help, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != words[0] {
			continue
		}
		if len(words) == 1 {
			return true
		}
		// "connection   add | set | enable": the second field and every field after a "|".
		second := words[1]
		for i := 1; i < len(f); i++ {
			if f[i] == second && (i == 1 || f[i-1] == "|") {
				return true
			}
		}
	}
	return false
}

// problems lists what is wrong with a command a document names. Nothing runs that its binary's top-level help
// doesn't list, and what runs gets --help before any argument, so a document's prose is never executed.
func (k *checker) problems(t *testing.T, c docCommand) []string {
	t.Helper()
	notCommand := func(out string) []string {
		return []string{fmt.Sprintf("%s: `%s` is not a command:\n%s", c.Where, c, indent(out))}
	}
	top := k.run(t, c.Binary, "--help")
	words := c.Words
	if len(words) > 2 {
		words = words[:2]
	}
	// Only a listed command runs: a word after a one-word command would be its argument, and its flags (--help
	// among them) would not be parsed.
	if len(words) > 0 && !listed(top, words) {
		return notCommand(top)
	}
	out := top
	if len(words) > 0 {
		out = k.run(t, c.Binary, append(slices.Clone(words), "--help")...)
	}
	if strings.Contains(strings.ToLower(out), "unknown command") {
		return notCommand(out)
	}
	for _, w := range c.Words[len(words):] { // a third word: the command's own help lists it
		if !listed(out, []string{w}) && !strings.Contains(out, " "+w+" ") {
			return notCommand(out)
		}
	}
	var bad []string
	for _, f := range c.Flags {
		if f == "help" || f == "h" {
			continue
		}
		// The whole flag: --to is not --to-recovery-key.
		if !regexp.MustCompile(`(^|[\s\[|,(])--?` + regexp.QuoteMeta(f) + `([\s=,\])|]|$)`).MatchString(out) {
			bad = append(bad, fmt.Sprintf("%s: `%s` has no flag --%s", c.Where, c, f))
		}
	}
	return bad
}

// bare maps the top-level command words of a binary's help (the first field of each listed command) to the binary.
func (k *checker) bare(t *testing.T, bin string) map[string]string {
	t.Helper()
	if bin == "" {
		return nil
	}
	out := map[string]string{}
	listing := false
	for _, line := range strings.Split(k.run(t, bin, "--help"), "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "commands:") {
			listing = true
			continue
		}
		f := strings.Fields(line)
		if listing && len(f) > 1 && strings.HasPrefix(line, "  ") && subWord.MatchString(f[0]) {
			out[f[0]] = bin
		}
	}
	if len(out) < 3 {
		t.Fatalf("%s --help lists only %v", bin, out)
	}
	return out
}

func indent(s string) string {
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return "\t" + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n\t")
}

func newChecker(t *testing.T) *checker {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the kelso binaries")
	}
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.work")); err != nil {
		t.Skipf("no go.work at %s (GOWORK=off or a module copy): the binaries of the other modules can't be built", root)
	}
	k := &checker{root: root, bin: t.TempDir(), home: t.TempDir(), help: map[string]string{}}
	for name, pkg := range binaries {
		cmd := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(k.bin, name), pkg) // #nosec G204 -- fixed packages of this repository
		cmd.Dir = root
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", pkg, err, b)
		}
	}
	return k
}

func TestOperationsDocsNameOnlyCommandsThatExist(t *testing.T) {
	k := newChecker(t)
	seen := map[string]bool{}
	for _, doc := range opsDocs {
		b, err := os.ReadFile(filepath.Join(k.root, doc.Path)) // #nosec G304 -- this repository's documents
		if err != nil {
			t.Fatal(err)
		}
		cmds := commandsIn(doc.Path, b, k.bare(t, doc.Bare))
		if len(cmds) < 5 {
			t.Fatalf("%s: only %d commands found; is the extraction broken?", doc.Path, len(cmds))
		}
		for _, c := range cmds {
			seen[c.String()] = true
			for _, p := range k.problems(t, c) {
				t.Error(p)
			}
		}
	}
	// The backup note names its tools.
	for _, want := range []string{"kelso-gateway keys export", "kelso-gateway keys restore", "kelso-gateway init", "install.sh"} {
		if !seen[want] {
			t.Errorf("16 or the README no longer names %s", want)
		}
	}
}

// The check catches what it is for: a command, a subcommand or a flag that doesn't exist.
func TestOperationsDocCheckFindsMissingCommands(t *testing.T) {
	k := newChecker(t)
	doc := strings.Join([]string{
		"Back up with `kelso-gateway backup` and `kelso-broker backup --to-recovery-key`.",
		"Run `kelso-gateway doctor`, `kelso nope`, `kelso-gateway admin nope` and `kelso-gateway init --control-plane <url>`.",
		"```",
		"sudo /usr/local/bin/kelso-gateway keys export --to-recovery-key \\",
		"  --gzip --out keys.json   # a flag that doesn't exist",
		"curl -fsSL https://x/install.sh | sh -s -- --mode compose --fast",
		"```",
		"A prefix is no flag: `kelso-gateway keys export --to FILE`; bare: `keys export --gzip`, `keys exprt`.",
		"Compose: `docker compose run --rm -T -e KEY gateway keys restore --from /dev/stdin --nope`.",
		"Fine: `kelso-gateway keys export --to-recovery-key --out FILE`, `kelso audit verify --full`,",
		"`kelso-broker connection add --connector github`, `kelso-broker --state-dir DIR status`, `tls bind --cert F`,",
		"`docker compose run --rm gateway keys export --to-recovery-key --out F`, `keys`, `default` (not commands).",
	}, "\n")
	var problems []string
	for _, c := range commandsIn("test.md", []byte(doc), k.bare(t, "kelso-gateway")) {
		problems = append(problems, k.problems(t, c)...)
	}
	text := strings.Join(problems, "\n")
	for _, want := range []string{"`kelso-gateway backup` is not", "`kelso-broker backup` is not", "`kelso-gateway doctor` is not",
		"`kelso nope` is not", "`kelso-gateway admin nope` is not", "`kelso-gateway init` has no flag --control-plane",
		"`kelso-gateway keys export` has no flag --gzip", "`install.sh` has no flag --fast",
		"`kelso-gateway keys export` has no flag --to\n", "`kelso-gateway keys exprt` is not",
		"`kelso-gateway keys restore` has no flag --nope"} {
		if !strings.Contains(text, want) {
			t.Errorf("not reported: %s\n%s", want, text)
		}
	}
	if len(problems) != 12 {
		t.Errorf("%d problems, want 12:\n%s", len(problems), text)
	}
}

func TestParseCommands(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string // command + " " + flags
	}{
		{"kelso-gateway keys export --to-recovery-key --out FILE", []string{"kelso-gateway keys export [to-recovery-key out]"}},
		{"sudo /usr/local/bin/kelso-gateway admin enrol-code", []string{"kelso-gateway admin enrol-code []"}},
		{"kelso-broker resolve HOST", []string{"kelso-broker resolve []"}},
		{"tar -C /var/lib/kelso --numeric-owner -cpf f gateway", nil},
		{"kelso-broker version", []string{"kelso-broker version []"}},
		{"kelso-broker trust revoke-key <kid>", []string{"kelso-broker trust revoke-key []"}},
		{"curl -fsSL https://x/install.sh | sh -s -- --mode compose", []string{"install.sh [mode]"}},
		{"curl -fsSL https://x/install.sh | tee f", []string{"install.sh []"}},
		{"sh install.sh --mode compose --dir d", []string{"install.sh [mode dir]"}},
		{"kelso-gateway serve --listen=:8443 && kelso-broker run", []string{"kelso-gateway serve [listen]", "kelso-broker run []"}},
		{"kelso-gw:abcd and kelso_owner", nil},
		{"kelso", []string{"kelso []"}},
		{"pg_restore -U postgres -d kelso --exit-on-error kelso.dump", nil},
		{"docker compose run --rm -T -e KEY gateway keys restore --from /dev/stdin", []string{"kelso-gateway keys restore [from]"}},
		{"docker compose exec broker status", []string{"kelso-broker status []"}},
		{"docker compose exec -T postgres pg_dump -U postgres -Fc kelso", nil},
		{"docker compose cp gateway:/home/nonroot/k.json .", nil},
		{"sudo kelso-gateway admin enrol-code", []string{"kelso-gateway admin enrol-code []"}},
	} {
		var got []string
		for _, c := range parseCommands(tc.in, "x", nil) {
			got = append(got, fmt.Sprintf("%s %v", c, c.Flags))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q: %q, want %q", tc.in, got, tc.want)
		}
	}
}

// In a document about one binary, a code span that starts with one of its commands is that binary's command.
func TestParseBareCommands(t *testing.T) {
	bare := map[string]string{"keys": "kelso-gateway", "serve": "kelso-gateway"}
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"keys export --to-recovery-key", []string{"kelso-gateway keys export [to-recovery-key]"}},
		{"serve --listen 127.0.0.1:8080", []string{"kelso-gateway serve [listen]"}},
		{"default", nil},
		{"keys", nil},
		{"the keys", nil},
	} {
		var got []string
		for _, c := range parseCommands(tc.in, "x", bare) {
			got = append(got, fmt.Sprintf("%s %v", c, c.Flags))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q: %q, want %q", tc.in, got, tc.want)
		}
	}
}
