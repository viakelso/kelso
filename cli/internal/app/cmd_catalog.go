package app

// Discovery (24 Discovery): `kelso catalog` (the agent catalog, one line per op), `kelso search <words>` (BM25 over
// ids, summaries and field names), `kelso describe <op>` (alias: `kelso ops describe`), and the
// generated help of `kelso <service> --help` and `kelso <service> <noun> <verb> --help`. Everything comes from the
// catalog the profile's view gives, so help can't drift from what a call accepts.

import (
	"context"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/resolve"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/view"
)

func init() {
	register(&command{
		name:    "catalog",
		summary: "The agent catalog: one line per op this profile can use here, with its fields and class",
		examples: []string{
			"kelso catalog",
			"kelso catalog github",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "services", Variadic: true}}},
		run: func(ctx context.Context, inv *invocation) error {
			ac, err := inv.agentCatalog(ctx)
			if err != nil {
				return err
			}
			if svcs, _ := inv.res.Args["services"].([]string); len(svcs) > 0 {
				ac = ac.only(svcs)
			}
			if inv.mode == output.JSON && inv.flag("_json") {
				return inv.print(ac.rows(), nil)
			}
			_, err = io.WriteString(inv.env.Stdout, ac.text())
			return err
		},
	})
	register(&command{
		name:     "search",
		summary:  "Find ops by words: ranked over ids, summaries and field names, in agent catalog lines",
		examples: []string{"kelso search merge pull request", "kelso search issue comment"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "words", Required: true, Variadic: true}}},
		run: func(ctx context.Context, inv *invocation) error {
			ac, err := inv.agentCatalog(ctx)
			if err != nil {
				return err
			}
			words, _ := inv.res.Args["words"].([]string)
			hits := ac.search(strings.Join(words, " "), 10)
			if inv.mode == output.JSON && inv.flag("_json") {
				var rows []map[string]any
				for _, op := range hits {
					rows = append(rows, ac.row(op))
				}
				return inv.print(rows, nil)
			}
			var b strings.Builder
			for _, op := range hits {
				b.WriteString(ac.line(op) + "\n")
			}
			if len(hits) == 0 {
				inv.note("no op matches; `kelso catalog` lists them all")
			}
			_, err = io.WriteString(inv.env.Stdout, b.String())
			return err
		},
	})
	describe := func(ctx context.Context, inv *invocation) error {
		op, err := inv.findOp(ctx, inv.str("op"))
		if err != nil {
			return err
		}
		if inv.flag("_json") {
			return inv.print(op, nil)
		}
		return inv.printOpHelp(ctx, op)
	}
	register(&command{
		name:     "describe",
		summary:  "Show one op: its fields with types and descriptions, accounts, class and examples (--json: the schemas)",
		examples: []string{"kelso describe github.issue.get", "kelso describe github.issue.create --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "op", Required: true}}},
		run:      describe,
	})
	register(&command{
		name:     "ops describe",
		summary:  "The same as `kelso describe`",
		examples: []string{"kelso ops describe github.issue.get", "kelso ops describe github.issue.create --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "op", Required: true}}},
		run:      describe,
	})
}

// criticalEffects are the effects that mark an op ·critical in the agent catalog.
var criticalEffects = []string{"money", "destructive", "security", "irreversible"}

// agentCatalog is the catalog as one profile and view see it.
type agentCatalog struct {
	profile  string // the profile's name; "" before profiles
	folder   string // the folder entry's path as written; "" when none applies
	ops      []*api.CatalogOp
	conns    []resolve.Connection // the visible connections inside the view
	accounts resolve.Accounts
	view     view.View
}

// agentCatalog builds the agent catalog of the command's profile and view.
func (inv *invocation) agentCatalog(ctx context.Context) (*agentCatalog, error) {
	res, err := inv.resolution(ctx)
	if err != nil {
		return nil, err
	}
	cat, err := inv.catalog(ctx)
	if err != nil {
		return nil, err
	}
	var conns []resolve.Connection
	if res.Accounts.Source != nil {
		if conns, err = res.Accounts.Source.Connections(ctx); err != nil {
			return nil, err
		}
	}
	ac := &agentCatalog{profile: res.Profile.Name, ops: latestOps(cat), accounts: res.Accounts, view: res.View}
	if res.Folder != nil {
		ac.folder = res.Folder.Path
	}
	for _, c := range conns {
		if res.View.AllowsService(c.Service) && res.View.AllowsAccount(c.ID) {
			ac.conns = append(ac.conns, c)
		}
	}
	return ac, nil
}

// only keeps the ops and accounts of the given services.
func (ac *agentCatalog) only(services []string) *agentCatalog {
	out := *ac
	out.ops, out.conns = nil, nil
	for _, op := range ac.ops {
		if s, _, _ := strings.Cut(op.Id, "."); slices.Contains(services, s) {
			out.ops = append(out.ops, op)
		}
	}
	for _, c := range ac.conns {
		if slices.Contains(services, c.Service) {
			out.conns = append(out.conns, c)
		}
	}
	return &out
}

// header is the catalog's first line: `# profile home (folder ~/src/api) · accounts: github@oss (default), …`.
func (ac *agentCatalog) header() string {
	name := ac.profile
	if name == "" {
		name = "-"
	}
	h := "# profile " + output.Clean(name)
	if ac.folder != "" {
		h += " (folder " + output.Clean(ac.folder) + ")"
	}
	h += " · accounts: " + ac.accountsLine()
	return h
}

// accountsLine lists the accounts per service in service order, each service's by reference, the default that
// applies marked; "none" without accounts.
func (ac *agentCatalog) accountsLine() string {
	by := map[string][]string{}
	var services []string
	for _, c := range ac.conns {
		if _, ok := by[c.Service]; !ok {
			services = append(services, c.Service)
		}
		ref := ac.accounts.Ref(c)
		if d, _, ok := ac.view.Default(c.Service); ok && d == c.ID {
			ref += " (default)"
		}
		by[c.Service] = append(by[c.Service], output.Clean(ref))
	}
	if len(services) == 0 {
		return "none"
	}
	sort.Strings(services)
	parts := make([]string, 0, len(services))
	for _, s := range services {
		refs := by[s]
		sort.Strings(refs)
		parts = append(parts, strings.Join(refs, ", "))
	}
	return strings.Join(parts, " · ")
}

func (ac *agentCatalog) text() string {
	var b strings.Builder
	b.WriteString(ac.header() + "\n")
	for _, op := range ac.ops {
		b.WriteString(ac.line(op) + "\n")
	}
	return b.String()
}

// line is one op's catalog line: the command words, its fields, its class.
func (ac *agentCatalog) line(op *api.CatalogOp) string {
	fields := strings.Join(opFields(op), " ")
	if fields == "" {
		fields = "-"
	}
	return output.Clean(strings.ReplaceAll(op.Id, ".", " ")) + "  " + output.Clean(fields) + "  " + ac.class(op)
}

func (ac *agentCatalog) rows() []map[string]any {
	out := make([]map[string]any, 0, len(ac.ops))
	for _, op := range ac.ops {
		out = append(out, ac.row(op))
	}
	return out
}

func (ac *agentCatalog) row(op *api.CatalogOp) map[string]any {
	return map[string]any{"op": op.Id, "version": op.Version, "command": "kelso " + strings.ReplaceAll(op.Id, ".", " "),
		"fields": opFields(op), "class": ac.class(op)}
}

// class is the op's kind, then ·critical for a critical effect, then the outcome preview over the connections in
// the view: ·deny when every one denies, else ·ask when any asks.
func (ac *agentCatalog) class(op *api.CatalogOp) string {
	c := string(op.Kind)
	for _, e := range op.Effects {
		if slices.Contains(criticalEffects, e) {
			c += "·critical"
			break
		}
	}
	n, deny, ask := 0, 0, 0
	for _, oc := range op.Connections {
		if !ac.view.AllowsAccount(oc.Connection) {
			continue
		}
		n++
		switch oc.Outcome {
		case "deny":
			deny++
		case "ask":
			ask++
		}
	}
	switch {
	case n > 0 && deny == n:
		c += "·deny"
	case ask > 0:
		c += "·ask"
	}
	return c
}

// opFields are an op's fields as the catalog shows them: the required ones in the schema's order, then the optional
// ones by name, in brackets.
func opFields(op *api.CatalogOp) []string {
	props, _ := op.InputSchema["properties"].(map[string]any)
	var required []string
	if rq, ok := op.InputSchema["required"].([]any); ok {
		for _, r := range rq {
			if s, ok := r.(string); ok {
				if _, declared := props[s]; declared && !slices.Contains(required, s) {
					required = append(required, s)
				}
			}
		}
	}
	var optional []string
	for k := range props {
		if !slices.Contains(required, k) {
			optional = append(optional, k)
		}
	}
	sort.Strings(optional)
	out := make([]string, 0, len(props))
	for _, k := range required {
		p, _ := props[k].(map[string]any)
		out = append(out, fieldToken(k, p))
	}
	for _, k := range optional {
		p, _ := props[k].(map[string]any)
		out = append(out, "["+fieldToken(k, p)+"]")
	}
	return out
}

// fieldToken is one field of a catalog line: name=<str>, <int>, <num>, <bool>, a string enum of at most 8 values as
// a|b|c, an array of scalars as name=<T>..., and name:=<json> for objects, arrays of objects and oneOf/anyOf.
func fieldToken(name string, p map[string]any) string {
	types, _, jsonOnly := argv.SchemaShape(p)
	if jsonOnly {
		return name + ":=<json>"
	}
	if len(types) == 1 && types[0] == "array" {
		items, _ := p["items"].(map[string]any)
		return name + "=" + scalarToken(items) + "..."
	}
	return name + "=" + scalarToken(p)
}

func scalarToken(p map[string]any) string {
	types, _, _ := argv.SchemaShape(p)
	if len(types) == 0 || slices.Contains(types, "string") {
		if e := enumStrings(p); len(e) > 0 && len(e) <= 8 && len(types) <= 1 {
			return strings.Join(e, "|")
		}
		return "<str>"
	}
	if len(types) == 1 {
		switch types[0] {
		case "integer":
			return "<int>"
		case "number":
			return "<num>"
		case "boolean":
			return "<bool>"
		}
	}
	if len(types) == 2 && slices.Contains(types, "integer") && slices.Contains(types, "number") {
		return "<num>"
	}
	return "<json>"
}

// search ranks the ops for the words by BM25 over their ids, titles, summaries and field names; at most limit, best
// first, ties by id.
func (ac *agentCatalog) search(query string, limit int) []*api.CatalogOp {
	q := tokens(query)
	if len(q) == 0 {
		return nil
	}
	docs := make([][]string, len(ac.ops))
	total := 0
	df := map[string]int{}
	for i, op := range ac.ops {
		text := op.Id + " " + op.Title
		if op.Summary != nil {
			text += " " + *op.Summary
		}
		props, _ := op.InputSchema["properties"].(map[string]any)
		for k := range props {
			text += " " + k
		}
		docs[i] = tokens(text)
		total += len(docs[i])
		seen := map[string]bool{}
		for _, t := range docs[i] {
			if !seen[t] {
				seen[t] = true
				df[t]++
			}
		}
	}
	if len(docs) == 0 {
		return nil
	}
	avg := float64(total) / float64(len(docs))
	const k1, b = 1.2, 0.75
	type hit struct {
		op    *api.CatalogOp
		score float64
	}
	var hits []hit
	n := float64(len(docs))
	for i, d := range docs {
		tf := map[string]int{}
		for _, t := range d {
			tf[t]++
		}
		score := 0.0
		for _, t := range q {
			f := float64(tf[t])
			if f == 0 {
				continue
			}
			idf := math.Log(1 + (n-float64(df[t])+0.5)/(float64(df[t])+0.5))
			score += idf * f * (k1 + 1) / (f + k1*(1-b+b*float64(len(d))/avg))
		}
		if score > 0 {
			hits = append(hits, hit{ac.ops[i], score})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].op.Id < hits[j].op.Id
	})
	var out []*api.CatalogOp
	for i := 0; i < len(hits) && i < limit; i++ {
		out = append(out, hits[i].op)
	}
	return out
}

// tokens splits text into lower-case words, with a light stemming of plural "s" so "issues" finds "issue".
func tokens(s string) []string {
	f := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	out := make([]string, 0, len(f))
	for _, w := range f {
		if len(w) > 3 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") {
			w = strings.TrimSuffix(w, "s")
		}
		out = append(out, w)
	}
	return out
}

// ---- help --------------------------------------------------------------------------------------------------------

// serviceHelp prints `kelso <service> --help`: the service's part of the agent catalog, its accounts and two examples.
func (inv *invocation) serviceHelp(ctx context.Context, service string) error {
	ac, err := inv.agentCatalog(ctx)
	if err != nil {
		return err
	}
	_, err = io.WriteString(inv.env.Stdout, ac.only([]string{service}).serviceHelp(service))
	return err
}

func (ac *agentCatalog) serviceHelp(service string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "kelso %s: the %s ops this profile can use here\n\nUsage:\n  kelso %s[@<account>] <noun>… <verb> [field=value…] [flags]\n\n",
		output.Clean(service), output.Clean(service), output.Clean(service))
	b.WriteString("Accounts: " + ac.accountsLine() + "\n\nOps:\n")
	for _, op := range ac.ops {
		b.WriteString("  " + ac.line(op) + "\n")
	}
	b.WriteString("\nExamples:\n")
	var first *api.CatalogOp
	for _, op := range ac.ops {
		if op.Kind == "read" {
			first = op
			break
		}
	}
	if first == nil && len(ac.ops) > 0 {
		first = ac.ops[0]
	}
	if first != nil {
		b.WriteString("  " + exampleCommand(service, first) + "\n")
		ref := service + "@<account>"
		if len(ac.conns) > 0 {
			ref = ac.accounts.Ref(ac.conns[0])
		}
		b.WriteString("  " + exampleCommand(output.Clean(ref), first) + "\n")
	}
	b.WriteString("\n`kelso " + output.Clean(service) + " <noun> <verb> --help` describes one op; fields are key=value, key:=json, key@=file, key@=- (stdin).\n")
	return b.String()
}

// exampleCommand is a command line for an op with its required fields filled with placeholders.
func exampleCommand(first string, op *api.CatalogOp) string {
	words := strings.Split(op.Id, ".")
	parts := append([]string{"kelso", first}, words[1:]...)
	props, _ := op.InputSchema["properties"].(map[string]any)
	if rq, ok := op.InputSchema["required"].([]any); ok {
		for _, r := range rq {
			k, _ := r.(string)
			p, ok := props[k].(map[string]any)
			if !ok {
				continue
			}
			parts = append(parts, exampleItem(k, p))
		}
	}
	return output.Clean(strings.Join(parts, " "))
}

func exampleItem(k string, p map[string]any) string {
	types, _, jsonOnly := argv.SchemaShape(p)
	if jsonOnly {
		if slices.Contains(types, "array") {
			return k + ":='[…]'"
		}
		return k + ":='{…}'"
	}
	if len(types) == 1 && types[0] == "array" {
		items, _ := p["items"].(map[string]any)
		return exampleItem(k, items)
	}
	if e := enumStrings(p); len(e) > 0 {
		return k + "=" + e[0]
	}
	switch {
	case len(types) == 0 || slices.Contains(types, "string"):
		return k + "=" + strings.ToUpper(k)
	case slices.Contains(types, "integer"), slices.Contains(types, "number"):
		if m, ok := p["minimum"].(float64); ok && m > 1 {
			return k + "=" + strconv.FormatFloat(m, 'f', -1, 64)
		}
		return k + "=1"
	case slices.Contains(types, "boolean"):
		return k + "=true"
	}
	return k + ":=…"
}

// printOpHelp prints an op's help: summary, class, accounts, fields with types, constraints and descriptions,
// flags and examples.
func (inv *invocation) printOpHelp(ctx context.Context, op *api.CatalogOp) error {
	ac, err := inv.agentCatalog(ctx)
	if err != nil {
		// Help needs no account list: without one, the op's own text.
		ac = &agentCatalog{}
	}
	service, _, _ := strings.Cut(op.Id, ".")
	_, err = io.WriteString(inv.env.Stdout, ac.only([]string{service}).opHelp(op))
	return err
}

func (ac *agentCatalog) opHelp(op *api.CatalogOp) string {
	var b strings.Builder
	service, _, _ := strings.Cut(op.Id, ".")
	words := strings.ReplaceAll(op.Id, ".", " ")
	title := op.Title
	if op.Summary != nil && *op.Summary != "" && *op.Summary != op.Title {
		title += ": " + *op.Summary
	}
	fmt.Fprintf(&b, "%s — %s\n", output.Clean(words), output.Clean(title))
	effects := "none"
	if len(op.Effects) > 0 {
		effects = strings.Join(op.Effects, ", ")
	}
	fmt.Fprintf(&b, "%s, risk %d, effects %s; op %s@%d; class %s\n\n", op.Kind, op.Risk, output.Clean(effects),
		output.Clean(op.Id), op.Version, ac.class(op))
	b.WriteString("Usage:\n  kelso " + output.Clean(service) + "[@<account>] " + output.Clean(strings.TrimPrefix(words, service+" ")))
	for _, f := range opFields(op) {
		b.WriteString(" " + output.Clean(f))
	}
	b.WriteString(" [flags]\n  kelso call " + output.Clean(op.Id) + " [field=value…] [--account <ref>] [--input JSON|@file|-]\n")
	if line := ac.opAccounts(op); line != "" {
		b.WriteString("\nAccounts: " + line + "\n")
	}
	for _, oc := range op.Connections {
		if oc.ProviderRule != nil {
			b.WriteString("\nRefused here: " + output.Clean(*oc.ProviderRule) + "\n")
			break
		}
	}
	props, _ := op.InputSchema["properties"].(map[string]any)
	if len(props) > 0 {
		b.WriteString("\nFields:\n")
		var rows [][]string
		required := map[string]bool{}
		if rq, ok := op.InputSchema["required"].([]any); ok {
			for _, r := range rq {
				if s, ok := r.(string); ok {
					required[s] = true
				}
			}
		}
		for _, f := range opFields(op) {
			name := strings.TrimSuffix(strings.TrimPrefix(f, "["), "]")
			key, _, _ := strings.Cut(strings.Replace(name, ":=", "=", 1), "=")
			p, _ := props[key].(map[string]any)
			var notes []string
			if required[key] {
				notes = append(notes, "required")
			}
			if _, nullable, _ := argv.SchemaShape(p); nullable {
				notes = append(notes, "null allowed")
			}
			notes = append(notes, constraints(p)...)
			desc := ""
			if d, ok := p["description"].(string); ok {
				desc = d
			}
			if len(notes) > 0 {
				desc = "(" + strings.Join(notes, ", ") + ") " + desc
			}
			rows = append(rows, []string{output.Clean(name), output.Clean(strings.TrimSpace(desc))})
		}
		writeAligned(&b, "  ", rows)
	}
	b.WriteString("\nFlags:\n")
	for _, f := range opSpec(op).Flags {
		fmt.Fprintf(&b, "  %s\n", output.Clean(flagUsage(f)))
	}
	b.WriteString("  --input JSON|-|@file        the whole input as a JSON object; fields and flags override its fields\n")
	if out := outputFields(op); out != "" {
		b.WriteString("\nOutput: " + output.Clean(out) + " (--fields a,b.c keeps some; --envelope adds screening, decision, account)\n")
	}
	b.WriteString("\nExamples:\n  " + exampleCommand(service, op) + "\n")
	if len(ac.conns) > 1 {
		b.WriteString("  " + exampleCommand(output.Clean(ac.accounts.Ref(ac.conns[0])), op) + "\n")
	}
	b.WriteString("  kelso call " + output.Clean(op.Id) + " --input @input.json\n")
	return b.String()
}

// opAccounts lists the accounts that can run the op with their outcome preview: github@oss (default), github@work·ask.
func (ac *agentCatalog) opAccounts(op *api.CatalogOp) string {
	var parts []string
	for _, oc := range op.Connections {
		var c *resolve.Connection
		for i := range ac.conns {
			if ac.conns[i].ID == oc.Connection {
				c = &ac.conns[i]
			}
		}
		if c == nil {
			continue
		}
		ref := ac.accounts.Ref(*c)
		switch {
		case oc.ProviderRule != nil:
			ref += "·provider rule"
		case oc.Outcome == "ask" || oc.Outcome == "deny":
			ref += "·" + string(oc.Outcome)
		}
		if d, _, ok := ac.view.Default(c.Service); ok && d == c.ID {
			ref += " (default)"
		}
		parts = append(parts, output.Clean(ref))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// constraints names a property's checks: enum, bounds, lengths, pattern.
func constraints(p map[string]any) []string {
	var out []string
	if e := enumStrings(p); len(e) > 8 {
		out = append(out, "one of "+strings.Join(e, "|"))
	}
	num := func(k string) (string, bool) {
		if v, ok := p[k].(float64); ok {
			return strconv.FormatFloat(v, 'f', -1, 64), true
		}
		return "", false
	}
	for _, c := range []struct{ key, label string }{{"minimum", "min"}, {"maximum", "max"}, {"minLength", "min length"},
		{"maxLength", "max length"}, {"minItems", "min items"}, {"maxItems", "max items"}} {
		if v, ok := num(c.key); ok {
			out = append(out, c.label+" "+v)
		}
	}
	if pat, ok := p["pattern"].(string); ok && len(pat) <= 60 {
		out = append(out, "pattern "+pat)
	}
	return out
}

// outputFields lists the top-level fields of an op's output.
func outputFields(op *api.CatalogOp) string {
	props, _ := op.OutputSchema["properties"].(map[string]any)
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}
