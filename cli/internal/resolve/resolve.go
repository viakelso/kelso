// Package resolve is the interface between the CLI's command grammar and its config and profile resolution
// (docs/design/24-agent-interface.md, Profiles and Accounts inside a profile).
//
// The command (cli/internal/app) parses the command line, asks a Resolver which profile, folder entry and view apply,
// and turns account references into connection ids with Accounts. cli/internal/profile implements the Resolver.
// cli/internal/catalogcache implements a ConnectionSource, which `kelso status` and Accounts read. Static and
// StaticConnections let each side test without the other.
//
// Errors are *Error, whose Code is one of the api/problem codes of 24 (profile_ambiguous, profile_not_allowed,
// folder_ambiguous, account_ambiguous, account_unknown, outside_focus, reauth_required, session_required,
// session_ended, file_refused); the command renders them with their choices and turns them into `next` commands.
package resolve

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/view"
)

// Rule is the rule of 24 Choosing the profile that chose the profile. `kelso status`, the MCP instructions and
// kelso_session_info show it.
type Rule string

// Rules, in the order they are tried.
const (
	RuleConfigDir        Rule = "config_dir"         // 1: KELSO_CONFIG_DIR outside the user config's profiles/: the only profile
	RuleConfigDirProfile Rule = "config_dir_profile" // 1: KELSO_CONFIG_DIR inside profiles/: as --profile, with the allow check
	RuleFlag             Rule = "flag"               // 2: --profile
	RuleEnv              Rule = "env"                // 3: KELSO_PROFILE
	RuleFolderOnly       Rule = "folder_only"        // 4: the folder entry's only profile
	RuleFolderDefault    Rule = "folder_default"     // 4: the folder entry's default
	RuleDefaultProfile   Rule = "default_profile"    // 5: default_profile, no folder entry applies
	RuleOnlyProfile      Rule = "only_profile"       // 5: the only profile there is, no folder entry applies
	// RuleFolderProfiles: one of the folder entry's profiles, which `kelso mcp` serves together (34).
	RuleFolderProfiles Rule = "folder_profiles"
	// RuleFolderChild: kelso mcp in a folder that allows a login profile and its child serves the child.
	RuleFolderChild Rule = "folder_child"
)

// Kind is a profile's kind.
type Kind string

// Kinds.
const (
	KindLogin Kind = "login" // a device login by `kelso login`
	KindChild Kind = "child" // minted from a parent profile by token exchange
)

// Args are the global flags that resolution reads.
type Args struct {
	Profile  string   // --profile
	Folder   string   // --folder
	Services []string // kelso mcp --services: narrows the view further
}

// Inputs is everything resolution reads besides the user config and the profile directories.
type Inputs struct {
	Args Args
	// Env looks an environment variable up (os.LookupEnv): KELSO_CONFIG_DIR, KELSO_PROFILE, KELSO_FOLDER, PWD,
	// KELSO_ACCOUNT_<SERVICE>, HOME and the config directory's variables.
	Env func(string) (string, bool)
	// Cwd is the process's working directory (os.Getwd). With $PWD from Env it decides folder_ambiguous.
	Cwd string
	// Interactive reports whether stdin and stderr are a terminal: only then may resolution start a child
	// profile's work session (otherwise session_required).
	Interactive bool
}

// Profile is the profile in use.
type Profile struct {
	Name    string // "" only under RuleConfigDir
	Kind    Kind
	Parent  string // a child's parent profile
	Gateway string // the gateway URL
}

// Focus is a folder entry's (or a profile's) soft limit (24 Soft and hard limits per folder).
type Focus struct {
	Services []string // connector ids; nil: all
	Accounts []string // account references as written (alias, label or id); nil: all
	Ops      []string // op globs; nil: all
}

// Folder is the folder entry that applies, as config.toml states it, with its directories resolved.
type Folder struct {
	Path      string            // as written ("~/work/acme/")
	Dir       string            // the entry's directory, resolved (symlinks followed)
	Profiles  []string          // the profiles allowed under it
	Default   string            // its default profile, if any
	Note      string            // at most 500 characters, as the user wrote it; the gateway cleans it
	Focus     Focus             // its soft limit
	Accounts  map[string]string // default account reference per service ("github" → "oss")
	Pins      []string          // op ids kept as direct MCP tools
	Budget    int               // the MCP tool budget in tokens; 0: the profile's or the gateway's
	ReadRoots []string          // extra directories file items may read without a terminal, resolved
}

// Client is how the command reaches the gateway as the profile.
type Client struct {
	// Dir is the profile's state directory (config.json, tokens.json, audit.json and the key, plus
	// profile.json): profiles/<name>/, or KELSO_CONFIG_DIR under RuleConfigDir.
	Dir string
}

// Resolved is the outcome of resolution for one command.
type Resolved struct {
	Profile Profile
	Rule    Rule
	// Folder is the folder entry that applies; nil when none does (or under RuleConfigDir, where nothing else is
	// read).
	Folder *Folder
	// WorkDir is the working directory resolution used (--folder, KELSO_FOLDER or the process's), resolved; `kelso
	// mcp` names it when no folder entry matched.
	WorkDir string
	// OverridesDefault is the folder entry's default when --profile or KELSO_PROFILE chose another allowed
	// profile, for the one stderr line of 24 ("profile acme from KELSO_PROFILE overrides this folder's default
	// acme-ro"); "" otherwise.
	OverridesDefault string
	// View is what the CLI sends as Kelso-View: the focus, the account defaults (KELSO_ACCOUNT_<SERVICE>, the
	// folder's, the profile's) turned into connection ids, pins, budget and note.
	View     view.View
	Accounts Accounts
	Client   Client
}

// Resolver chooses the profile, the folder entry and the view of a command. cli/internal/profile implements it.
type Resolver interface {
	Resolve(ctx context.Context, in Inputs) (Resolved, error)
}

// Static is a Resolver that always returns R, or Err when set, for tests.
type Static struct {
	R   Resolved
	Err error
}

// Resolve returns s.R or s.Err.
func (s Static) Resolve(context.Context, Inputs) (Resolved, error) {
	if s.Err != nil {
		return Resolved{}, s.Err
	}
	return s.R, nil
}

// Error is a resolution failure with a stable code of api/problem. Choices list the candidates of an ambiguity;
// Next holds argv arrays of the commands that would fix it, built from the caller's own arguments and kelso's own
// references only. The command adds `next` for the errors that leave it empty.
type Error struct {
	Code    problem.Code
	Message string
	Choices []kelso.Choice
	Next    [][]string
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

// Connection is one connection the profile's token can see, as the catalog (cli/internal/catalogcache) lists it.
type Connection struct {
	ID       string // con_…
	Service  string // the connector id
	Label    string
	Identity string // the account at the service (the broker's identity probe), when known
	Kind     string // the account's kind: "person", "bot", or "" when unknown
	Scope    string // shared or personal
	Owner    string // a personal connection's owner (usr_…)
	Status   string
}

// ConnectionSource lists the connections the profile's token can see. cli/internal/catalogcache implements it.
type ConnectionSource interface {
	Connections(ctx context.Context) ([]Connection, error)
}

// StaticConnections is a ConnectionSource over a fixed list, for tests.
type StaticConnections []Connection

// Connections returns the list.
func (s StaticConnections) Connections(context.Context) ([]Connection, error) { return s, nil }

// Accounts turns account references into connection ids (24 How an account is named).
type Accounts struct {
	// Aliases are the profile's local aliases: service → alias → connection id. "default" is never an alias.
	Aliases map[string]map[string]string
	Source  ConnectionSource
}

// Resolve returns the connection id an account reference names for a service. A reference is a local alias, a
// connection label or a connection id, optionally prefixed by the service ("github@work"). A reference that
// matches more than one connection (an alias of one is another's label) is account_ambiguous: no namespace ranks
// over another. One that matches no visible connection of the service, or an alias whose id the token can't see,
// is account_unknown. Both list the service's visible accounts as choices. A prefix naming another service is
// invalid_input.
func (a Accounts) Resolve(ctx context.Context, service, ref string) (string, error) {
	if svc, rest, ok := strings.Cut(ref, "@"); ok {
		if svc != service {
			return "", &Error{Code: problem.InvalidInput,
				Message: "account " + ref + " belongs to " + svc + ", not " + service}
		}
		ref = rest
	}
	if ref == "" {
		return "", &Error{Code: problem.InvalidInput, Message: "empty account reference"}
	}
	var visible []Connection
	if a.Source != nil {
		all, err := a.Source.Connections(ctx)
		if err != nil {
			return "", err
		}
		for _, c := range all {
			if c.Service == service {
				visible = append(visible, c)
			}
		}
	}
	aliasID, isAlias := a.Aliases[service][ref]
	if kind, ok := ReservedKind(ref); ok && !isAlias {
		return a.byKind(service, ref, kind, visible)
	}
	matched := map[string]bool{}
	if isAlias {
		matched[aliasID] = true
	}
	for _, c := range visible {
		if c.Label == ref || c.ID == ref {
			matched[c.ID] = true
		}
	}
	switch len(matched) {
	case 0:
		return "", &Error{Code: problem.AccountUnknown, Message: service + "@" + ref + " names no account of this profile",
			Choices: a.choices(service, visible, nil)}
	case 1:
		for id := range matched {
			for _, c := range visible {
				if c.ID == id {
					return id, nil
				}
			}
			return "", &Error{Code: problem.AccountUnknown,
				Message: "alias " + service + "@" + ref + " names " + id + ", which this profile can't see",
				Choices: a.choices(service, visible, nil)}
		}
	}
	return "", &Error{Code: problem.AccountAmbiguous,
		Message: service + "@" + ref + " names " + strconv.Itoa(len(matched)) + " accounts (an alias and a label); use the connection id",
		Choices: a.choices(service, visible, matched)}
}

// Ref is how kelso names a connection to the user: service@alias when the profile has one alias for it, else
// service@label, else service@id.
func (a Accounts) Ref(c Connection) string {
	var alias string
	n := 0
	for al, id := range a.Aliases[c.Service] {
		if id == c.ID {
			alias, n = al, n+1
		}
	}
	switch {
	case n == 1:
		return c.Service + "@" + alias
	case c.Label != "":
		return c.Service + "@" + c.Label
	}
	return c.Service + "@" + c.ID
}

// choices lists the visible connections of a service (only those in keep, when set), sorted by reference. A
// matched id the token can't see is listed by id alone.
func (a Accounts) choices(service string, visible []Connection, keep map[string]bool) []kelso.Choice {
	var out []kelso.Choice
	seen := map[string]bool{}
	for _, c := range visible {
		if keep != nil && !keep[c.ID] {
			continue
		}
		seen[c.ID] = true
		out = append(out, kelso.Choice{Ref: a.Ref(c), ID: c.ID, Label: c.Label, Identity: c.Identity, Kind: c.Kind})
	}
	for id := range keep {
		if !seen[id] {
			out = append(out, kelso.Choice{Ref: service + "@" + id, ID: id})
		}
	}
	slices.SortFunc(out, func(x, y kelso.Choice) int { return strings.Compare(x.Ref, y.Ref) })
	return out
}

// The reserved account references (24 How an account is named): "me" names the only visible account of the service
// whose kind is person, "bot" the only bot, as the gateway resolves them. They name a kind, never a label; an
// alias of that name made before they were reserved still names its connection.
const (
	RefMe  = "me"
	RefBot = "bot"
)

// ReservedKind returns the account kind a reserved reference names.
func ReservedKind(ref string) (string, bool) {
	switch ref {
	case RefMe:
		return "person", true
	case RefBot:
		return "bot", true
	}
	return "", false
}

// byKind resolves a reserved reference: none of the kind is account_unknown, several account_ambiguous.
func (a Accounts) byKind(service, ref, kind string, visible []Connection) (string, error) {
	matched := map[string]bool{}
	for _, c := range visible {
		if c.Kind == kind {
			matched[c.ID] = true
		}
	}
	switch len(matched) {
	case 0:
		return "", &Error{Code: problem.AccountUnknown, Message: service + "@" + ref + ": no visible " + service + " account is a " + kind,
			Choices: a.choices(service, visible, nil)}
	case 1:
		for id := range matched {
			return id, nil
		}
	}
	return "", &Error{Code: problem.AccountAmbiguous,
		Message: service + "@" + ref + " names " + strconv.Itoa(len(matched)) + " accounts; name one",
		Choices: a.choices(service, visible, matched)}
}
