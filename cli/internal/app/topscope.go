package app

import (
	"regexp"
	"slices"
	"strings"
	"sync"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/pkg/oauthscope"
)

// topScope is what `kelso login --admin` asks for: defaultScope and every session-only scope
// (oauthscope.SessionOnly, the gateway's rule) that an operation one of the CLI's commands calls takes (its
// x-kelso-cli names the command, its x-kelso-scopes the scopes), read from the embedded OpenAPI document. The top
// level (a fresh passkey, a short session) is the only family that carries the session-only scopes; the gateway
// grants at most what the user's roles allow. admin:audit is left to --audit.
var topScope = sync.OnceValues(func() (string, error) {
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		return "", err
	}
	scopes := strings.Fields(defaultScope)
	for _, o := range ops {
		if !slices.ContainsFunc(cliCommands(o.CLI), isCommand) {
			continue
		}
		for _, s := range o.Scopes {
			if oauthscope.SessionOnly(s) && s != auditScope && !slices.Contains(scopes, s) {
				scopes = append(scopes, s)
			}
		}
	}
	return strings.Join(scopes, " "), nil
})

// auditScope erases audit entries; `kelso login --admin` asks for it only with --audit.
const auditScope = "admin:audit"

// cliWord is one word of a command name in an x-kelso-cli annotation; "approve|deny" names two commands.
var cliWord = regexp.MustCompile(`^[a-z][a-z0-9-]*(\|[a-z][a-z0-9-]*)*$`)

// cliCommands returns the command names an x-kelso-cli annotation gives ("kelso team disable|enable" gives "team
// disable" and "team enable"): the words after kelso up to the first that isn't one (an argument, a note in
// parentheses). An annotation that names no command ("none (browser page)") gives none.
func cliCommands(annotation string) []string {
	rest, ok := strings.CutPrefix(annotation, "kelso ")
	if !ok {
		return nil
	}
	var words []string
	for _, w := range strings.Fields(rest) {
		if !cliWord.MatchString(w) {
			break
		}
		words = append(words, w)
	}
	if len(words) == 0 {
		return nil
	}
	var out []string
	for _, alt := range strings.Split(words[len(words)-1], "|") {
		out = append(out, strings.Join(append(slices.Clone(words[:len(words)-1]), alt), " "))
	}
	return out
}

// isCommand reports whether name is one of the CLI's commands.
func isCommand(name string) bool {
	return slices.ContainsFunc(commands, func(c *command) bool { return c.name == name })
}
