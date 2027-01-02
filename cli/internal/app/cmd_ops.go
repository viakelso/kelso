package app

// Op commands (24 Command grammar, ADR-0033):
//
//	kelso <service>[@<account>] <noun>… <verb> [field…] [flags]
//	kelso call <op>[@version] [field…] [--account <ref>] [--input …]
//
// Fields are key=value items typed by the op's input schema (argv.ParseItems); --key flags work too, and an item
// and a flag for the same key is a usage error. Both override --input. The account is `service@ref`, or
// --account (with --connection and -c as aliases), turned into a connection id through resolve.Accounts; without
// one, the gateway chooses (POST /v1/ops/{op}: the view's default, else the only account, else account_ambiguous).
// The profile's view goes with every catalog read and call as Kelso-View.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/catalogcache"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/filegate"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/resolve"
	"viakelso.com/kelso/pkg/hostenv"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/view"
)

// Flags every op call takes.
var opCallFlags = []argv.Flag{
	{Name: "account", Field: "_account", Kind: argv.String, Help: "the account: an alias, a connection label or id, or me (your own account) or bot, optionally service@ (else the default, else the only one)"},
	{Name: "connection", Field: "_connection", Short: "c", Kind: argv.String, Help: "the same as --account"},
	{Name: "dry-run", Field: "_dry_run", Kind: argv.Bool, Help: "show the decision and the account without executing or creating an approval"},
	{Name: "wait", Field: "_wait", Kind: argv.Bool, Help: "if held for approval, wait for the decision and print the result"},
	{Name: "timeout", Field: "_timeout", Kind: argv.String, Help: "how long --wait waits (Go duration, default 10m)"},
	{Name: "idempotency-key", Field: "_idempotency_key", Kind: argv.String, Help: "idempotency key (default: random per call)"},
	{Name: "envelope", Field: "_envelope", Kind: argv.Bool, Help: "print the whole call response: data, screening, decision and account"},
}

func init() {
	register(&command{
		name:     "ops list",
		summary:  "List the ops this token can call, with the policy outcome per connection",
		examples: []string{"kelso ops list", "kelso ops list --json --fields id,kind"},
		run: func(ctx context.Context, inv *invocation) error {
			cat, err := inv.catalog(ctx)
			if err != nil {
				return err
			}
			rows := make([]map[string]any, 0, len(cat.Ops))
			for _, op := range cat.Ops {
				var conns []string
				for _, c := range op.Connections {
					name := c.Connection
					if c.Label != nil {
						name = *c.Label
					}
					outcome := string(c.Outcome)
					if c.ProviderRule != nil {
						outcome = "provider rule"
					}
					conns = append(conns, name+":"+outcome)
				}
				rows = append(rows, map[string]any{"id": op.Id, "version": op.Version, "kind": op.Kind, "risk": op.Risk,
					"title": op.Title, "connections": strings.Join(conns, ", "), "command": "kelso " + strings.ReplaceAll(op.Id, ".", " ")})
			}
			if inv.mode == output.JSON {
				return inv.print(cat.Ops, nil)
			}
			return inv.print(rows, []output.Column{{Header: "OP", Path: "id"}, {Header: "KIND", Path: "kind"}, {Header: "RISK", Path: "risk"}, {Header: "CONNECTIONS", Path: "connections"}, {Header: "TITLE", Path: "title"}})
		},
	})
	register(&command{
		name:    "call",
		details: "Returned service content may be wrapped in ⟦untrusted:…⟧, including your own comment when read back. The markers keep service content distinct from kelso instructions.",
		summary: "Call an op by id, with key=value fields or --input JSON",
		missing: "kelso ops list shows the ops you can call, for example: kelso call github.user.get",
		examples: []string{
			"kelso call github.user.get",
			"kelso call github.issue.get owner=acme name=api number=412",
			"kelso call github.pull.merge --account github@work --input @merge.json --wait",
		},
		spec: argv.Spec{Input: true, Args: []argv.Arg{{Name: "op", Required: true}, {Name: "items", Variadic: true}},
			Flags: append(slices.Clone(opCallFlags), allFlag)},
		run: func(ctx context.Context, inv *invocation) error {
			ref := inv.str("op")
			op, err := inv.findOp(ctx, ref)
			if err != nil {
				return err
			}
			service, _, _ := strings.Cut(op.Id, ".")
			inv.call = &opCall{form: formCall, service: service, opRef: ref, rest: callRest(inv.env.Args, ref)}
			input, err := inv.buildInput(op, inv.res)
			if err != nil {
				return err
			}
			conn, err := inv.chosenAccount(ctx, service, "")
			if err != nil {
				return err
			}
			if inv.flag("_all") {
				return inv.callAll(ctx, op, conn, input)
			}
			return inv.callOpAny(ctx, ref, conn, input, op)
		},
	})
}

// ---- resolution --------------------------------------------------------------------------------------------------

func (inv *invocation) getwd() (string, error) {
	if inv.env.Getwd != nil {
		return inv.env.Getwd()
	}
	return os.Getwd()
}

// preGlobal reads a global flag's value from the command line before the command's own spec parsed it (resolution
// runs before an op command's spec exists): `--name value` or `--name=value`, before any `--`.
func (inv *invocation) preGlobal(name string) string {
	if inv.res != nil {
		if v, ok := inv.res.Values["_"+strings.TrimPrefix(name, "--")].(string); ok {
			return v
		}
	}
	args := inv.env.Args
	for i, a := range args {
		if a == "--" {
			break
		}
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

// viewHeader is the Kelso-View header of the command: "" when the profile sets no view.
func (inv *invocation) viewHeader(ctx context.Context) (string, error) {
	res, err := inv.resolution(ctx)
	if err != nil {
		return "", err
	}
	if reflect.DeepEqual(res.View, view.View{}) {
		return "", nil
	}
	h, err := res.View.Encode()
	if err != nil {
		return "", clierr.New("config", clierr.ExitOther, "the profile's view can't be sent: "+err.Error(), "check the folder entry and the profile in config.toml")
	}
	return h, nil
}

// catalogCache is the catalog of the resolved profile and view.
func (inv *invocation) catalogCache(res *resolve.Resolved) *catalogcache.Cache {
	if inv.cache != nil {
		return inv.cache
	}
	hv := ""
	if !reflect.DeepEqual(res.View, view.View{}) {
		hv, _ = res.View.Encode()
	}
	inv.cache = &catalogcache.Cache{
		Dir:  res.Client.Dir,
		View: hv,
		FetchCatalog: func(ctx context.Context, etag string) (catalogcache.Fetched, error) {
			s, err := inv.open()
			if err != nil {
				return catalogcache.Fetched{}, err
			}
			resp, err := s.api().GetCatalog(ctx, func(_ context.Context, r *http.Request) error {
				if etag != "" {
					r.Header.Set("If-None-Match", etag)
				}
				if hv != "" {
					r.Header.Set(view.Header, hv)
				}
				return nil
			})
			if err != nil {
				return catalogcache.Fetched{}, err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
			if err != nil {
				return catalogcache.Fetched{}, err
			}
			switch resp.StatusCode {
			case http.StatusNotModified:
				return catalogcache.Fetched{NotModified: true, ETag: etag}, nil
			case http.StatusOK:
				var cat api.Catalog
				if err := json.Unmarshal(body, &cat); err != nil {
					return catalogcache.Fetched{}, clierr.New("internal", clierr.ExitOther, "the gateway's catalog doesn't decode", "")
				}
				return catalogcache.Fetched{Catalog: &cat, ETag: resp.Header.Get("ETag")}, nil
			}
			return catalogcache.Fetched{}, kelso.ProblemFrom(resp, body)
		},
		FetchConnections: func(ctx context.Context) ([]api.Connection, error) {
			s, err := inv.open()
			if err != nil {
				return nil, err
			}
			r, err := s.api().ListConnectionsWithResponse(ctx, &api.ListConnectionsParams{})
			if err := check(r, err, http.StatusOK); err != nil {
				return nil, err
			}
			return slices.DeleteFunc(r.JSON200.Items, func(c api.Connection) bool { return c.NoAccess != nil && *c.NoAccess }), nil
		},
	}
	return inv.cache
}

func (inv *invocation) catalog(ctx context.Context) (*api.Catalog, error) {
	res, err := inv.resolution(ctx)
	if err != nil {
		return nil, err
	}
	return inv.catalogCache(res).Catalog(ctx)
}

// latestOps returns the catalog's ops, one per id (its latest version), sorted by id.
func latestOps(cat *api.Catalog) []*api.CatalogOp {
	byID := map[string]*api.CatalogOp{}
	for i := range cat.Ops {
		op := &cat.Ops[i]
		if cur := byID[op.Id]; cur == nil || op.Version > cur.Version {
			byID[op.Id] = op
		}
	}
	out := make([]*api.CatalogOp, 0, len(byID))
	for _, op := range byID {
		out = append(out, op)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

// findOp finds "id" (its latest version) or "id@version" in the catalog.
func (inv *invocation) findOp(ctx context.Context, ref string) (*api.CatalogOp, error) {
	cat, err := inv.catalog(ctx)
	if err != nil {
		return nil, err
	}
	id, ver, hasVer := strings.Cut(ref, "@")
	var best *api.CatalogOp
	for i := range cat.Ops {
		op := &cat.Ops[i]
		if op.Id != id || hasVer && strconv.Itoa(op.Version) != ver {
			continue
		}
		if best == nil || op.Version > best.Version {
			best = op
		}
	}
	if best == nil {
		return nil, &kelso.Problem{Code: "not_found", Status: 404, Title: output.Clean(ref) + " is not in this profile's catalog",
			Detail: "`kelso catalog` lists the ops; `kelso search <words>` finds one"}
	}
	return best, nil
}

// ---- generated commands ------------------------------------------------------------------------------------------

// runOpCommand runs `kelso <service>[@<account>] <noun>… <verb> [field…] [flags]`: the longest leading run of words
// that names an op of the service in the catalog.
func (inv *invocation) runOpCommand(ctx context.Context, args []string) error {
	var words []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || argv.IsItem(a) {
			break
		}
		words = append(words, a)
	}
	if len(words) == 0 {
		return clierr.Usage("unknown command; `kelso --help` lists the commands")
	}
	service, account, _ := strings.Cut(words[0], "@")
	cat, err := inv.catalog(ctx)
	if err != nil {
		var ce *clierr.Error
		if errors.As(err, &ce) && ce.Code == "unauthenticated" {
			return clierr.Usage(fmt.Sprintf("unknown command %q; ops commands need `kelso login` first", output.Clean(words[0])))
		}
		return err
	}
	var op *api.CatalogOp
	n := 0
	for _, o := range latestOps(cat) {
		parts := strings.Split(o.Id, ".")
		if parts[0] != service || len(parts) > len(words) || len(parts) <= n {
			continue
		}
		if slices.Equal(parts[1:], words[1:len(parts)]) {
			op, n = o, len(parts)
		}
	}
	if op == nil {
		if hasService(cat, service) {
			if len(words) == 1 {
				return inv.serviceHelp(ctx, service)
			}
			return clierr.Usage(fmt.Sprintf("unknown command %q; `kelso %s --help` lists the %s ops",
				output.Clean(strings.Join(words, " ")), output.Clean(service), output.Clean(service)))
		}
		return clierr.Usage(fmt.Sprintf("unknown command %q; `kelso --help` lists commands and `kelso catalog` the ops", output.Clean(strings.Join(words, " "))))
	}
	rest := args[n:]
	inv.call = &opCall{form: formService, service: service, words: words[1:n], opRef: op.Id, rest: rest}
	spec := opSpec(op)
	res, err := argv.ParseWith(spec, globalFlags, rest, inv.parseOptions())
	if err != nil {
		if helpRequested(rest) {
			return inv.printOpHelp(ctx, op)
		}
		return err
	}
	if inv.setGlobals(res) {
		return inv.printOpHelp(ctx, op)
	}
	input, err := inv.buildInput(op, res)
	if err != nil {
		return err
	}
	conn, err := inv.chosenAccount(ctx, service, account)
	if err != nil {
		return err
	}
	if inv.flag("_all") {
		return inv.callAll(ctx, op, conn, input)
	}
	if inv.res.Set["_out"] {
		return inv.downloadOp(ctx, conn, op, input)
	}
	return inv.callOpAny(ctx, op.Id, conn, input, op)
}

func hasService(cat *api.Catalog, service string) bool {
	for _, op := range cat.Ops {
		if s, _, _ := strings.Cut(op.Id, "."); s == service {
			return true
		}
	}
	return false
}

// parseOptions are the readers of the command's files and stdin: files through the file-read rule.
func (inv *invocation) parseOptions() argv.Options {
	return argv.Options{Stdin: inv.stdin, ReadFile: inv.readFile, Stage: inv.stageItem(context.Background())}
}

// readFile reads a file a command line names (`key@=path`, `key:@=path`, `--input @path`) under the file-read rule.
func (inv *invocation) readFile(path string) ([]byte, error) {
	g, err := inv.fileGate(context.Background())
	if err != nil {
		return nil, err
	}
	return g.ReadFile(path)
}

// fileGate is the file-read rule of the command (24 What a file item may read).
func (inv *invocation) fileGate(ctx context.Context) (filegate.Gate, error) {
	res, err := inv.resolution(ctx)
	if err != nil {
		return filegate.Gate{}, err
	}
	getenv := inv.env.Getenv
	var refused []string
	add := func(d string) {
		if d != "" && filepath.IsAbs(d) && !slices.Contains(refused, filepath.Clean(d)) {
			refused = append(refused, filepath.Clean(d))
		}
	}
	if d, err := config.Dir(getenv); err == nil {
		add(d)
	}
	add(res.Client.Dir)
	home := getenv("HOME")
	// The user's own directories by $HOME and the XDG variables, and again by the account's home directory, so an
	// agent can't move them out of the rule by setting HOME or XDG_CONFIG_HOME for one command.
	for _, h := range []string{home, accountHome()} {
		for _, d := range kelsoDirs(getenv, h, h == home) {
			add(d)
		}
	}
	// A host install's state and env files (deploy/install.sh, pkg/hostenv): the gateway's and the broker's keys.
	add(getenv("KELSO_STATE_DIR"))
	add(getenv("KELSO_HOST_ENV_DIR"))
	add(hostenv.SharedDir)
	add("/var/lib/kelso")
	add("/var/lib/kelso-gateway")
	tmp := getenv("TMPDIR")
	if tmp == "" {
		tmp = os.TempDir()
	}
	g := filegate.Gate{Refused: refused, Interactive: inv.env.StdinTTY, WorkDir: res.WorkDir, Home: home, TempDir: tmp}
	if cwd, err := inv.getwd(); err == nil {
		g.Base = cwd
	}
	if res.Folder != nil {
		g.ReadRoots = res.Folder.ReadRoots
	}
	return g, nil
}

// accountHome is the home directory of the account kelso runs as (not $HOME); "" when it can't be told.
func accountHome() string {
	if u, err := user.Current(); err == nil {
		return u.HomeDir
	}
	return ""
}

// kelsoDirs are the kelso directories under home: the CLI's config and state, and a user install's data and host
// env directories. withEnv also takes the XDG variables, which name the current $HOME's directories only.
func kelsoDirs(getenv func(string) string, home string, withEnv bool) []string {
	xdg := func(name, def string) string {
		if x := getenv(name); withEnv && x != "" {
			return x
		}
		if home == "" {
			return ""
		}
		return filepath.Join(home, def)
	}
	switch runtime.GOOS {
	case "darwin", "ios":
		if home == "" {
			return nil
		}
		as := filepath.Join(home, "Library", "Application Support")
		return []string{filepath.Join(as, "kelso"), filepath.Join(as, "kelso-host"), filepath.Join(xdg("XDG_DATA_HOME", ".local/share"), "kelso")}
	case "windows", "plan9":
		if d, err := os.UserConfigDir(); err == nil {
			return []string{filepath.Join(d, "kelso")}
		}
		return nil
	}
	var out []string
	for _, d := range []string{xdg("XDG_CONFIG_HOME", ".config"), xdg("XDG_STATE_HOME", ".local/state"), xdg("XDG_DATA_HOME", ".local/share")} {
		if d != "" {
			out = append(out, filepath.Join(d, "kelso"))
		}
	}
	if d := xdg("XDG_CONFIG_HOME", ".config"); d != "" {
		out = append(out, filepath.Join(d, "kelso-host"))
	}
	return out
}

// buildInput is the op's input: the --input object, the flags over it, the items over both. An item and a flag for
// the same key is a usage error.
func (inv *invocation) buildInput(op *api.CatalogOp, res *argv.Result) (map[string]any, error) {
	items, _ := res.Args["items"].([]string)
	for _, a := range items {
		if !argv.IsItem(a) {
			return nil, clierr.Usage("unexpected argument: fields are key=value (`kelso describe " + op.Id + "` lists them)")
		}
	}
	parsed, err := argv.ParseItems(op.InputSchema, items, inv.parseOptions())
	if err != nil {
		return nil, err
	}
	input := inv.opInput()
	for _, k := range parsed.Keys {
		if res.Set[k] {
			return nil, clierr.Usage(fmt.Sprintf("%s is given as a field and as a flag; give it once", k))
		}
		v := parsed.Values[k]
		if old, ok := input[k].(map[string]any); ok && parsed.Dotted(k) {
			v = mergeObjects(old, v.(map[string]any))
		}
		input[k] = v
	}
	return input, nil
}

// mergeObjects returns a copy of base with over's fields set over it, recursively for objects in both.
func mergeObjects(base, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		bm, ok1 := out[k].(map[string]any)
		om, ok2 := v.(map[string]any)
		if ok1 && ok2 {
			v = mergeObjects(bm, om)
		}
		out[k] = v
	}
	return out
}

// chosenAccount turns the account the command names (service@ref, --account, --connection, -c) into a connection
// id; "" when it names none (the gateway applies the view's default, else the only account).
func (inv *invocation) chosenAccount(ctx context.Context, service, fromWord string) (string, error) {
	refs := map[string]bool{}
	var names []string
	for _, r := range []string{fromWord, inv.str("_account"), inv.str("_connection")} {
		if r == "" {
			continue
		}
		bare := strings.TrimPrefix(r, service+"@")
		if !refs[bare] {
			refs[bare] = true
			names = append(names, r)
		}
	}
	switch len(names) {
	case 0:
		return "", nil
	case 1:
	default:
		return "", clierr.Usage("the command names two accounts (" + output.Clean(strings.Join(names, ", ")) + "); name one")
	}
	res, err := inv.resolution(ctx)
	if err != nil {
		return "", err
	}
	if inv.call != nil {
		inv.call.explicit = true
	}
	return res.Accounts.Resolve(ctx, service, names[0])
}

// opSpec builds the flags of an op command from its input schema; fields come as items. A property whose flag
// name is reserved (a global or op-call flag) gets the flag --in-<name>, so no input field can ever set --account,
// --json or the like; its item keeps the plain name.
func opSpec(op *api.CatalogOp) argv.Spec {
	spec := argv.Spec{Input: true, Flags: append([]argv.Flag(nil), opCallFlags...), Args: []argv.Arg{{Name: "items", Variadic: true}}}
	props, _ := op.InputSchema["properties"].(map[string]any)
	names := make([]string, 0, len(props))
	for k := range props {
		names = append(names, k)
	}
	sort.Strings(names)
	used := map[string]bool{}
	for _, f := range spec.Flags {
		used[f.Name] = true
	}
	for _, name := range names {
		p, _ := props[name].(map[string]any)
		flag := argv.Kebab(name)
		if !validFlagName(flag) {
			continue // settable only through items and --input
		}
		if reserved[flag] {
			flag = "in-" + flag
		}
		if used[flag] {
			continue
		}
		used[flag] = true
		f := argv.Flag{Name: flag, Field: name, Help: summaryOf(p)}
		types, nullable := schemaTypes(p)
		f.Nullable = nullable
		switch {
		case len(types) == 1 && types[0] == "boolean":
			f.Kind = argv.Bool
		case len(types) == 1 && types[0] == "integer":
			f.Kind = argv.Int
		case len(types) == 1 && types[0] == "number":
			f.Kind = argv.Number
		case len(types) == 1 && types[0] == "string":
			f.Kind = argv.String
			f.Values = enumStrings(p)
		case len(types) == 1 && types[0] == "array":
			items, _ := p["items"].(map[string]any)
			it, _ := schemaTypes(items)
			switch {
			case len(it) == 1 && it[0] == "string":
				f.Kind = argv.List
				f.Values = enumStrings(items)
			case len(it) == 1 && it[0] == "integer":
				f.Kind = argv.IntList
			default:
				f.Kind = argv.JSON
			}
		default:
			f.Kind = argv.JSON
		}
		// Required fields are checked by the schema, not by the parser, so items and --input can supply them.
		spec.Flags = append(spec.Flags, f)
	}
	return withAllFlag(op, withStageFlags(op, withDownloadFlags(op, spec)))
}

func validFlagName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return s[0] != '-'
}

func schemaTypes(p map[string]any) ([]string, bool) {
	var out []string
	nullable := false
	switch t := p["type"].(type) {
	case string:
		out = []string{t}
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				if s == "null" {
					nullable = true
					continue
				}
				out = append(out, s)
			}
		}
	}
	return out, nullable
}

func enumStrings(p map[string]any) []string {
	e, ok := p["enum"].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, v := range e {
		s, ok := v.(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

func summaryOf(p map[string]any) string {
	d, _ := p["description"].(string)
	if i := strings.IndexByte(d, '\n'); i >= 0 {
		d = d[:i]
	}
	if len(d) > 80 {
		d = d[:79] + "…"
	}
	return d
}

// validateInput checks input against the op's schema before anything is sent. Errors name the path and the
// failing keyword, never the value.
func validateInput(op *api.CatalogOp, input map[string]any) error {
	if op == nil || len(op.InputSchema) == 0 {
		return nil
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(noLoader{})
	if err := c.AddResource("kelso:input.json", map[string]any(op.InputSchema)); err != nil {
		return nil //nolint:nilerr // an uncompilable schema is the gateway's to enforce
	}
	sch, err := c.Compile("kelso:input.json")
	if err != nil {
		return nil //nolint:nilerr // an uncompilable schema is the gateway's to enforce
	}
	inst, err := output.Normalize(input)
	if err != nil {
		return clierr.Usage("input is not valid JSON")
	}
	inst = numbersToFloat(inst)
	verr := sch.Validate(inst)
	if verr == nil {
		return nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(verr, &ve) {
		return clierr.Usage("input does not match the op's schema")
	}
	var issues []kelso.ProblemError
	collect(ve, &issues)
	if len(issues) == 0 {
		issues = append(issues, kelso.ProblemError{Path: "/", Message: "does not match the schema"})
	}
	e := clierr.New("invalid_input", clierr.ExitUsage, "input does not match the op's schema", "`kelso describe "+op.Id+"` shows the fields")
	e.Errors = issues
	return e
}

func collect(ve *jsonschema.ValidationError, out *[]kelso.ProblemError) {
	if len(ve.Causes) == 0 {
		kw := ve.ErrorKind.KeywordPath()
		keyword := "schema"
		if len(kw) > 0 {
			keyword = kw[len(kw)-1]
		}
		*out = append(*out, kelso.ProblemError{Path: "/" + strings.Join(ve.InstanceLocation, "/"), Message: "fails " + keyword})
		return
	}
	for _, c := range ve.Causes {
		collect(c, out)
	}
}

// numbersToFloat converts json.Number to float64, the form the validator expects.
func numbersToFloat(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = numbersToFloat(e)
		}
	case []any:
		for i, e := range x {
			x[i] = numbersToFloat(e)
		}
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return f
		}
	}
	return v
}

type noLoader struct{}

func (noLoader) Load(string) (any, error) {
	return nil, errors.New("remote schema references are not loaded")
}

func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ---- calling -----------------------------------------------------------------------------------------------------

// callOp calls one op on a named connection (a download's dry run).
func (inv *invocation) callOp(ctx context.Context, conn, opID string, input map[string]any, op *api.CatalogOp) error {
	return inv.callOpAny(ctx, opID, conn, input, op)
}

// postOp sends POST /v1/ops/{op}[@v] with the view, the account (when named) and the input.
func (inv *invocation) postOp(ctx context.Context, opRef, conn string, input map[string]any, dryRun bool) (*api.CallOpAnyResponse, error) {
	s, err := inv.open()
	if err != nil {
		return nil, err
	}
	req := api.OpCallRequest{Input: input}
	if conn != "" {
		req.Connection = &conn
	}
	if dryRun {
		req.DryRun = &dryRun
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, clierr.Usage("input is not valid JSON")
	}
	key := inv.str("_idempotency_key")
	if key == "" {
		key = newIdempotencyKey()
	}
	params := &api.CallOpAnyParams{IdempotencyKey: &key}
	hv, err := inv.viewHeader(ctx)
	if err != nil {
		return nil, err
	}
	if hv != "" {
		params.KelsoView = &hv
	}
	r, err := s.api().CallOpAnyWithBodyWithResponse(ctx, opRef, params, "application/json", bytes.NewReader(body))
	if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
		return nil, err
	}
	return r, nil
}

// callOpAny calls one op (the gateway chooses the account when conn is "") and prints the result, waiting for an
// approval with --wait.
func (inv *invocation) callOpAny(ctx context.Context, opRef, conn string, input map[string]any, op *api.CatalogOp) error {
	if err := validateInput(op, input); err != nil {
		return err
	}
	r, err := inv.postOp(ctx, opRef, conn, input, inv.flag("_dry_run"))
	if err != nil {
		return err
	}
	if r.JSON202 != nil {
		return inv.held(ctx, r.JSON202)
	}
	return inv.printCallResult(ctx, r.JSON200)
}

// printCallResult prints an op's result: its data (JSON off a terminal), or with --envelope the whole response; the
// account and screening lines go to stderr.
func (inv *invocation) printCallResult(ctx context.Context, res *api.CallResult) error {
	if res == nil {
		return clierr.New("internal", clierr.ExitOther, "empty result", "")
	}
	inv.noteAccount(ctx, res.Account, res.Status == api.CallResultStatusDryRun)
	inv.noteScreening(res.Screening)
	if inv.flag("_envelope") {
		if err := inv.print(res, nil); err != nil {
			return err
		}
		return inv.toolError(res)
	}
	if res.Status == api.CallResultStatusDryRun {
		out := map[string]any{"status": res.Status, "decision": res.Decision}
		if res.Account != nil {
			out["account"] = res.Account
		}
		return inv.print(out, nil)
	}
	if err := inv.print(res.Data, nil); err != nil {
		return err
	}
	return inv.toolError(res)
}

// toolError ends a vendor tool call the server answered as failed (status tool_error) with a non-zero exit: the
// answer is printed, and a script checking the exit code doesn't take it for a success.
func (inv *invocation) toolError(res *api.CallResult) error {
	if res.Status != api.CallResultStatusToolError {
		return nil
	}
	if data, ok := res.Data.(map[string]any); ok && data["input_required"] != nil {
		inv.note("the service's tool didn't finish: it asked a question (input_required, call %s), which is above; "+
			"kelso sent no answer", res.Call)
		return exitStatus(clierr.ExitOther)
	}
	inv.note("the service's tool answered with an error (status tool_error, call %s); its answer is above", res.Call)
	return exitStatus(clierr.ExitOther)
}

// noteAccount writes `via github@work (octo-work)` when the profile has more than one account of the service (24
// Output), and always for a dry run.
func (inv *invocation) noteAccount(ctx context.Context, a *api.CallAccount, always bool) {
	if a == nil {
		return
	}
	ref, many := inv.localRef(ctx, a)
	if !many && !always {
		return
	}
	line := "via " + ref
	if s := callAccountText(a); s != "" {
		line += " (" + output.Clean(s) + ")"
	}
	inv.note("%s", line)
}

// localRef is how the profile names a call's account (its alias, else the gateway's reference), and whether the
// profile has more than one account of the service.
func (inv *invocation) localRef(ctx context.Context, a *api.CallAccount) (string, bool) {
	service, _, _ := strings.Cut(a.Ref, "@")
	res, err := inv.resolution(ctx)
	if err != nil || res.Accounts.Source == nil {
		return a.Ref, false
	}
	conns, err := res.Accounts.Source.Connections(ctx)
	if err != nil {
		return a.Ref, false
	}
	ref, n := a.Ref, 0
	for _, c := range conns {
		if c.Service != service || !res.View.AllowsAccount(c.ID) {
			continue
		}
		n++
		if c.ID == a.Id {
			ref = res.Accounts.Ref(c)
		}
	}
	return ref, n > 1
}

// noteScreening writes the withheld values once per call (24 What agents see).
func (inv *invocation) noteScreening(sc *api.Screening) {
	if sc == nil || len(sc.Fields) == 0 {
		return
	}
	fields := inv.noteLeftOut(sc.Fields)
	var ids []string
	for _, f := range fields {
		if f.Release != nil && *f.Release != "" && !slices.Contains(ids, *f.Release) {
			ids = append(ids, *f.Release)
		}
	}
	if len(ids) == 0 {
		changed, marked := 0, 0
		for _, f := range fields {
			switch {
			case f.Actions != nil && len(*f.Actions) > 0, f.Action != nil && *f.Action != "":
				changed++
			case f.Injection != nil && (f.Injection.Level == api.ScreeningFieldInjectionLevelHigh ||
				f.Injection.Level == api.ScreeningFieldInjectionLevelBlocked):
				marked++ // base is every service text's level: no note
			}
		}
		switch {
		case changed > 0:
			inv.note("%d %s changed by kelso (masked or removed); --envelope shows the screening block", changed, plural(changed, "value", "values"))
		case marked > 0:
			inv.note("%d %s may hold instructions to an agent: marked untrusted, nothing removed; --envelope shows the screening block",
				marked, plural(marked, "value", "values"))
		}
		return
	}
	noun := "values"
	if len(ids) == 1 {
		noun = "value"
	}
	inv.note("%d %s withheld by kelso (%s): don't guess them. To ask your user: kelso content release %s",
		len(ids), noun, strings.Join(ids, ", "), ids[0])
}

// noteLeftOut names the fields a write's answer leaves out because reading the item isn't allowed, with the rule, and
// returns the other fields.
func (inv *invocation) noteLeftOut(fields []api.ScreeningField) []api.ScreeningField {
	var names, rules []string
	rest := make([]api.ScreeningField, 0, len(fields))
	for _, f := range fields {
		if f.Actions == nil || len(*f.Actions) != 1 || (*f.Actions)[0].Kind != "read_not_allowed" {
			rest = append(rest, f)
			continue
		}
		name := f.Path
		if name == "" {
			name = "the whole answer"
		}
		names = append(names, output.Clean(name))
		if r := (*f.Actions)[0].Rule; r != nil && *r != "" && !slices.Contains(rules, *r) {
			rules = append(rules, output.Clean(*r))
		}
	}
	if len(names) > 0 {
		why := ""
		if len(rules) > 0 {
			why = " (" + strings.Join(rules, ", ") + ")"
		}
		inv.note("left out of the answer, because reading it isn't allowed%s: %s", why, strings.Join(names, ", "))
	}
	return rest
}

// held handles a 202: print the approval and exit 5, or wait with --wait.
func (inv *invocation) held(ctx context.Context, ar *api.ApprovalRequired) error {
	on := ""
	if ar.Account != nil {
		ref, _ := inv.localRef(ctx, ar.Account)
		on = " on " + ref
		if s := callAccountText(ar.Account); s != "" {
			on += " (" + output.Clean(s) + ")"
		}
	}
	where := "in kelso"
	if ar.Approval.PageUrl != nil {
		where = "at " + output.Clean(*ar.Approval.PageUrl)
	}
	if !inv.flag("_wait") {
		if err := inv.print(ar, nil); err != nil {
			return err
		}
		inv.note("held for approval %s %s%s. A person allowed to approve this request decides %s. Wait: kelso approvals wait %s",
			ar.Approval.Id, strconv.Quote(output.Clean(ar.Approval.Summary)), on, where, ar.Approval.Id)
		return exitStatus(clierr.ExitApprovalPending)
	}
	inv.note("held for approval %s %s%s; waiting for a person to decide %s", ar.Approval.Id,
		strconv.Quote(output.Clean(ar.Approval.Summary)), on, where)
	inv.ownCall = true
	return inv.waitApproval(ctx, ar.Approval.Id)
}

func (inv *invocation) timeout(def time.Duration) (time.Duration, error) {
	v := inv.str("_timeout") // op commands
	if v == "" {
		v = inv.str("timeout")
	}
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, clierr.Usage("--timeout takes a duration like 90s or 10m")
	}
	return d, nil
}

// waitApproval waits until the approval is terminal and prints the outcome with its exit code.
func (inv *invocation) waitApproval(ctx context.Context, id string) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	d, err := inv.timeout(10 * time.Minute)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	w, err := s.client.WaitApproval(wctx, id, 30)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		inv.note("still waiting for approval %s", id)
		return exitStatus(clierr.ExitApprovalPending)
	}
	if err != nil {
		return err
	}
	return inv.finishWait(w)
}

func (inv *invocation) finishWait(w *api.ApprovalWait) error {
	status := kelso.CallStatus(w.Approval)
	switch status {
	case api.ApprovalStatusExecuted:
		if (inv.call != nil || inv.ownCall) && w.Result != nil {
			return inv.printCallResult(context.Background(), w.Result)
		}
		if w.Result == nil && w.Internal == nil {
			inv.note("approval %s executed (call %s); no result came with it: the gateway keeps a call's result for a "+
				"while, for the caller and the user it acts for only, so it is no longer kept, or it is not yours to "+
				"read. The audit log has the call", w.Approval.Id, w.Approval.Call)
		}
		if inv.mode == output.JSON {
			return inv.print(w, nil)
		}
		if w.Result != nil {
			return inv.printCallResult(context.Background(), w.Result)
		}
		return inv.print(w.Approval, approvalColumns)
	case api.ApprovalStatusFailed, api.ApprovalStatusUnknown:
		if err := inv.print(w, nil); err != nil {
			return err
		}
		code := ""
		if w.Approval.ResultCode != nil {
			code = *w.Approval.ResultCode
		}
		if w.Problem != nil {
			code = string(w.Problem.Code)
		}
		// Say why, not only "failed": the code and the reason the gateway kept on the approval.
		if why := approvalFailure(w.Approval); why != "" {
			inv.note("approval %s %s: %s", w.Approval.Id, status, why)
		}
		said := w.Approval.ServiceDetail != nil || w.Problem != nil && w.Problem.Unanswered != nil // what became of it
		if status == api.ApprovalStatusFailed && !said && (w.Problem == nil || w.Problem.ReachedService == nil ||
			*w.Problem.ReachedService != api.ProblemReachedServiceNo) {
			inv.note("%s", clierr.CheckFirst)
		}
		if status == api.ApprovalStatusUnknown {
			return exitStatus(clierr.ExitUnknownOutcome)
		}
		if code != "" {
			return exitStatus(clierr.FromProblem(&kelso.Problem{Code: code}).Exit)
		}
		return exitStatus(clierr.ExitOther)
	default: // denied, expired, cancelled
		if err := inv.print(w, nil); err != nil {
			return err
		}
		inv.note("approval %s: %s", w.Approval.Id, w.Approval.Status)
		return exitStatus(clierr.ExitDenied)
	}
}

// approvalFailure is "<code>: <reason>" of an approval whose call failed, from what the gateway kept on it.
func approvalFailure(a api.Approval) string {
	if a.ServiceDetail != nil && *a.ServiceDetail != "" {
		return output.Clean(*a.ServiceDetail)
	}
	var parts []string
	if a.ResultCode != nil && *a.ResultCode != "" {
		parts = append(parts, *a.ResultCode)
	}
	if a.ResultSummary != nil && *a.ResultSummary != "" {
		parts = append(parts, *a.ResultSummary)
	}
	return strings.Join(parts, ": ")
}

// ---- next --------------------------------------------------------------------------------------------------------

// Forms of an op call.
const (
	formService = "service" // kelso <service>[@ref] <words>… [rest]
	formCall    = "call"    // kelso call <op> [rest]
)

// opCall is the op call a command makes, to build `next` from the caller's own arguments.
type opCall struct {
	form     string
	service  string
	words    []string // the command words after the service
	opRef    string   // the op id (with @version when the caller gave it), for kelso call
	rest     []string // the caller's arguments after the command words (kelso call: the whole command line)
	explicit bool     // the command named an account
}

// accountFlags are the flags that name an account, left out of a `next` that names its own.
var accountFlags = map[string]bool{"--account": true, "--connection": true, "-c": true}

// argvWith is the caller's command with the account ref instead of the one it named, if any.
func (c *opCall) argvWith(ref string) []string {
	var rest []string
	for i := 0; i < len(c.rest); i++ {
		a := c.rest[i]
		if accountFlags[a] {
			i++
			continue
		}
		if name, _, ok := strings.Cut(a, "="); ok && accountFlags[name] {
			continue
		}
		rest = append(rest, a)
	}
	if c.form == formCall {
		return append([]string{"kelso", "call", c.opRef, "--account", ref}, rest...)
	}
	return append(append([]string{"kelso", ref}, c.words...), rest...)
}

// callRest is the command line of `kelso call` without the word call and the op.
func callRest(args []string, opRef string) []string {
	var out []string
	call, op := false, false
	for _, a := range args {
		switch {
		case !call && a == "call":
			call = true
		case call && !op && a == opRef:
			op = true
		default:
			out = append(out, a)
		}
	}
	return out
}

// addNext fills an error's `next` (and localises its choices) when it has none: the commands that pick each
// account, the default for here, a login for this profile. Never a wider profile: only sideways or down.
func (inv *invocation) addNext(e *clierr.Error) {
	if len(e.Next) > 0 {
		return
	}
	ctx := context.Background()
	switch problem.Code(e.Code) {
	case problem.AccountAmbiguous, problem.AccountUnknown, problem.OutsideFocus, problem.ActorMismatch:
		if inv.call == nil || len(e.Choices) == 0 {
			return
		}
		inv.localChoices(ctx, e.Choices)
		for _, c := range e.Choices {
			e.Next = append(e.Next, inv.call.argvWith(c.Ref))
		}
		if problem.Code(e.Code) == problem.AccountAmbiguous {
			name := strings.TrimPrefix(e.Choices[0].Ref, inv.call.service+"@")
			def := []string{"kelso", "account", "default", inv.call.service, name}
			if res := inv.resolved; res != nil && res.Folder != nil {
				def = append(def, "--folder", res.Folder.Dir)
			} else if res != nil && res.Profile.Name != "" {
				def = append(def, "--profile", res.Profile.Name)
			}
			e.Next = append(e.Next, def)
		}
	case problem.Unauthenticated, problem.ReauthRequired, problem.AuthorizationInactive, problem.AuthorizationExpired:
		login := []string{"kelso", "login"}
		if res := inv.resolved; res != nil && res.Profile.Name != "" && res.Profile.Kind != resolve.KindChild {
			login = append(login, "--profile", res.Profile.Name)
		}
		if res := inv.resolved; res == nil || res.Profile.Kind != resolve.KindChild {
			e.Next = [][]string{login}
		}
	case problem.ProfileAmbiguous:
		for _, c := range e.Choices {
			e.Next = append(e.Next, append([]string{"kelso", "--profile", c.Ref}, inv.env.Args...))
		}
	}
}

// localChoices names each choice by the profile's reference (its alias when it has one).
func (inv *invocation) localChoices(ctx context.Context, choices []kelso.Choice) {
	res := inv.resolved
	if res == nil || res.Accounts.Source == nil {
		return
	}
	conns, err := res.Accounts.Source.Connections(ctx)
	if err != nil {
		return
	}
	for i, ch := range choices {
		for _, c := range conns {
			if ch.ID != "" && c.ID == ch.ID {
				choices[i].Ref = res.Accounts.Ref(c)
				if choices[i].Identity == "" {
					choices[i].Identity = c.Identity
				}
			}
		}
	}
	slices.SortFunc(choices, func(a, b kelso.Choice) int { return strings.Compare(a.Ref, b.Ref) })
}

// identityOf is an account's identity from a connection object: its label at the service, with where it is when the
// probe says (a Slack user in a workspace: "alex, Acme"), as the gateway shows it in choices and results.
func identityOf(label, context *string) string {
	if label == nil || *label == "" {
		return ""
	}
	if context != nil && *context != "" {
		return *label + ", " + *context
	}
	return *label
}

// accountText says who an account acts as (06 Identity probe): "you: alex, Acme" for a person, "bot:
// kelso-bot, Acme" for a bot, the identity alone when the kind is unknown.
func accountText(identity, kind string) string {
	switch {
	case identity == "":
		return kind
	case kind == "person":
		return "you: " + identity
	case kind == "bot":
		return "bot: " + identity
	}
	return identity
}

// callAccountText is accountText for a call's account.
func callAccountText(a *api.CallAccount) string {
	id, kind := "", ""
	if a.Identity != nil {
		id = *a.Identity
	}
	if a.Kind != nil {
		kind = string(*a.Kind)
	}
	return accountText(id, kind)
}
