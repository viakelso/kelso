package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common"
	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"github.com/google/cel-go/ext"
	"github.com/google/cel-go/interpreter"

	_ "time/tzdata" // time helpers with an explicit zone work the same on every host

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// CEL cost limits (07 CEL conditions): per expression, and in total per decision.
const (
	CostLimitPerExpression uint64 = 10_000
	CostLimitPerDecision   uint64 = 100_000
)

// The CEL view of the descriptor. Field names follow the descriptor schema of 07 (snake_case). Missing parts (no op
// on a raw request, no mcp outside tier 2) are zero values, so `when` reads them without has() checks.
type (
	celConnection struct {
		ID        string    `cel:"id"`
		Connector string    `cel:"connector"`
		Env       string    `cel:"env"`
		Scope     string    `cel:"scope"`
		Owner     string    `cel:"owner"`
		Access    string    `cel:"access"`
		Broker    celBroker `cel:"broker"`
	}
	celBroker struct {
		Group     string            `cel:"group"`
		Labels    map[string]string `cel:"labels"`
		Assurance string            `cel:"assurance"`
	}
	celOp struct {
		ID       string   `cel:"id"`
		Version  int64    `cel:"version"`
		Kind     string   `cel:"kind"`
		Risk     int64    `cel:"risk"`
		Effects  []string `cel:"effects"`
		Flow     []string `cel:"flow"`
		Resource string   `cel:"resource"`
		Wire     string   `cel:"wire"`
		// Known and ClassifiedBy (31): whether an op, a pattern or a pinned document classified the request.
		Known        bool   `cel:"known"`
		ClassifiedBy string `cel:"classified_by"`
	}
	celHTTP struct {
		Method       string `cel:"method"`
		PathTemplate string `cel:"path_template"`
		Path         string `cel:"path"`
	}
	celGraphQL struct {
		Type          string   `cel:"type"`
		Roots         []string `cel:"roots"`
		OperationName string   `cel:"operation_name"`
	}
	celMCP struct {
		Server         string `cel:"server"`
		Tool           string `cel:"tool"`
		DefinitionHash string `cel:"definition_hash"`
		Class          string `cel:"class"`
	}
	celPrincipal struct {
		ID       string   `cel:"id"`
		Kind     string   `cel:"kind"`
		Level    string   `cel:"level"`
		Roles    []string `cel:"roles"`
		Chain    []string `cel:"chain"`
		Root     string   `cel:"root"`
		ClientID string   `cel:"client_id"`
		DPoP     bool     `cel:"dpop"`
		App      string   `cel:"app"`
		Of       string   `cel:"of"`
	}
	celSession struct {
		ID          string   `cel:"id"`
		Taint       string   `cel:"taint"`
		ConfMax     string   `cel:"conf_max"`
		ReadSources []string `cel:"read_sources"`
	}
	// celCtx is the request context beyond the call: ctx.watch.
	celCtx struct {
		Watch bool `cel:"watch"`
	}
)

// matchesTarget(field, list) is a macro that expands to a hidden function taking the targets map. The function
// differs by the rule's polarity (the list rule of 07 Matchers), so there are two environments, one per polarity.
const (
	matchesTargetAllow       = "kelso_matches_target_allow"
	matchesTargetRestrictive = "kelso_matches_target_restrictive"
	globOverload             = "kelso_glob_string_string"
)

var (
	envOnce sync.Once
	envs    [2]*cel.Env // [0] allow rules, [1] restrictive rules
	envErr  error
)

func typeName(v any) string {
	t := reflect.TypeOf(v)
	return "policy." + t.Name()
}

// celEnv returns the CEL environment for a rule's polarity: the descriptor variables, standard CEL, string
// extensions, the network library (ip and cidr parsing only), glob() and matchesTarget(). It holds nothing that reads
// the network, the database or response bodies.
func celEnv(restrictive bool) (*cel.Env, error) {
	envOnce.Do(func() {
		targetsArgs := []*cel.Type{cel.MapType(cel.StringType, cel.ListType(cel.StringType)), cel.StringType, cel.ListType(cel.StringType)}
		base, err := cel.NewEnv(
			// The network library registers its types; it must come before NativeTypes wraps the provider.
			ext.Network(),
			ext.NativeTypes(
				reflect.TypeFor[celConnection](), reflect.TypeFor[celBroker](), reflect.TypeFor[celOp](),
				reflect.TypeFor[celHTTP](), reflect.TypeFor[celGraphQL](), reflect.TypeFor[celMCP](),
				reflect.TypeFor[celPrincipal](), reflect.TypeFor[celSession](), reflect.TypeFor[celCtx](),
				ext.ParseStructTags(true),
			),
			cel.Variable("workspace", cel.StringType),
			cel.Variable("connection", cel.ObjectType(typeName(celConnection{}))),
			cel.Variable("tier", cel.StringType),
			cel.Variable("action", cel.StringType),
			cel.Variable("op", cel.ObjectType(typeName(celOp{}))),
			cel.Variable("http", cel.ObjectType(typeName(celHTTP{}))),
			cel.Variable("graphql", cel.ObjectType(typeName(celGraphQL{}))),
			cel.Variable("mcp", cel.ObjectType(typeName(celMCP{}))),
			cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("targets", cel.MapType(cel.StringType, cel.ListType(cel.StringType))),
			cel.Variable(hiddenTargets, cel.MapType(cel.StringType, cel.ListType(cel.StringType))),
			cel.Variable("principal", cel.ObjectType(typeName(celPrincipal{}))),
			cel.Variable("session", cel.ObjectType(typeName(celSession{}))),
			cel.Variable("now", cel.TimestampType),
			cel.Variable("ctx", cel.ObjectType(typeName(celCtx{}))),
			ext.Strings(),
			cel.Function("glob",
				cel.Overload(globOverload, []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
					cel.BinaryBinding(celGlob))),
			cel.Function(matchesTargetAllow,
				cel.Overload(matchesTargetAllow+"_overload", targetsArgs, cel.BoolType,
					cel.FunctionBinding(matchesTargetBinding(false)))),
			cel.Function(matchesTargetRestrictive,
				cel.Overload(matchesTargetRestrictive+"_overload", targetsArgs, cel.BoolType,
					cel.FunctionBinding(matchesTargetBinding(true)))),
			cel.ParserRecursionLimit(64),
			cel.ParserExpressionSizeLimit(MaxWhenBytes),
			cel.CrossTypeNumericComparisons(true),
		)
		if err != nil {
			envErr = err
			return
		}
		for i, impl := range []string{matchesTargetAllow, matchesTargetRestrictive} {
			envs[i], err = base.Extend(cel.Macros(cel.GlobalMacro("matchesTarget", 2, expandMatchesTarget(impl))))
			if err != nil {
				envErr = err
				return
			}
		}
	})
	if envErr != nil {
		return nil, envErr
	}
	if restrictive {
		return envs[1], nil
	}
	return envs[0], nil
}

// hiddenTargets is a second name for the targets variable that only the matchesTarget macro uses. compileWhen
// refuses expressions that mention it, so no comprehension variable can shadow it.
const hiddenTargets = "__kelso_targets"

// celVariables are the names a `when` expression may not rebind as a comprehension variable.
var celVariables = []string{"workspace", "connection", "tier", "action", "op", "http", "graphql", "mcp", "args",
	"targets", "principal", "session", "now", "ctx", hiddenTargets}

// expandMatchesTarget rewrites matchesTarget(field, list) to impl(__kelso_targets, field, list).
func expandMatchesTarget(impl string) cel.MacroFactory {
	return func(eh cel.MacroExprFactory, _ ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
		return eh.NewCall(impl, eh.NewIdent(hiddenTargets), args[0], args[1]), nil
	}
}

// celGlob is glob(value, pattern) with op-id semantics ('*' matches any run). An invalid pattern is an error, which
// fails the rule closed.
func celGlob(value, pattern ref.Val) ref.Val {
	v, ok1 := value.(types.String)
	p, ok2 := pattern.(types.String)
	if !ok1 || !ok2 {
		return types.NewErr("glob: expected strings")
	}
	g, err := compileGlob(string(p), globID)
	if err != nil {
		return types.NewErr("glob: invalid pattern")
	}
	return types.Bool(g.match(string(v)))
}

// matchesTargetBinding returns the implementation for one polarity: the same list rule as the targets matcher.
func matchesTargetBinding(restrictive bool) func(args ...ref.Val) ref.Val {
	return func(args ...ref.Val) ref.Val {
		if len(args) != 3 {
			return types.NewErr("matchesTarget: wrong arguments")
		}
		m, ok := args[0].(traits.Mapper)
		field, ok2 := args[1].(types.String)
		list, ok3 := args[2].(traits.Lister)
		if !ok || !ok2 || !ok3 {
			return types.NewErr("matchesTarget: wrong arguments")
		}
		allowed := map[string]bool{}
		it := list.Iterator()
		for it.HasNext() == types.True {
			s, ok := it.Next().(types.String)
			if !ok {
				return types.NewErr("matchesTarget: list of strings expected")
			}
			allowed[string(s)] = true
		}
		var values []string
		if v, found := m.Find(field); found {
			l, ok := v.(traits.Lister)
			if !ok {
				return types.NewErr("matchesTarget: bad targets")
			}
			it := l.Iterator()
			for it.HasNext() == types.True {
				s, ok := it.Next().(types.String)
				if !ok {
					return types.NewErr("matchesTarget: bad targets")
				}
				values = append(values, string(s))
			}
		}
		return types.Bool(targetHolds(values, allowed, restrictive))
	}
}

// celProgram is a compiled `when`.
type celProgram struct {
	src    string
	prg    cel.Program
	roles  bool // it reads principal.roles
	person bool // it reads the personal identity that a handover changes
	// byRole: for an agent of the workspace it is never true, because of the roles alone.
	byRole bool
}

var errWhenNotBool = errors.New("when must be a boolean expression")

// compileWhen parses and type-checks a `when` expression and plans it with the per-expression cost limit. The
// rule's polarity (restrictive: its outcome is not allow) selects matchesTarget's list semantics. Unless the rule is
// limited to exact op ids (exactOps), every args.<field> it reads must be guarded by has(args.<field>) or
// '<field>' in args (07 CEL conditions): a different op may lack the field, and the rule would then fail closed on
// every call to it.
//
// targetCheck, when set, is called for every matchesTarget(field, list) whose field is a literal, with the list's
// string literals; dynamic says the list is not only string literals (a variable, or an element that is an
// expression), so the caller can refuse values that aren't in the canonical form request targets have.
func compileWhen(src string, restrictive, exactOps bool, targetCheck targetCheck) (*celProgram, error) {
	if strings.Contains(src, hiddenTargets) {
		return nil, fmt.Errorf("%s is reserved", hiddenTargets)
	}
	env, err := celEnv(restrictive)
	if err != nil {
		return nil, err
	}
	a, iss := env.Compile(src)
	if iss != nil && iss.Err() != nil {
		if reads, err := whenMayReadLabel(src); err == nil && reads && strings.Contains(src, "label") {
			return nil, fmt.Errorf("a condition can't read connection.label, because a name can change: compare connection.id "+
				"with the connection's id: %w", iss.Err())
		}
		return nil, iss.Err()
	}
	if !a.OutputType().IsExactType(cel.BoolType) {
		return nil, errWhenNotBool
	}
	if err := checkWhenAST(a.NativeRep().Expr(), exactOps); err != nil {
		return nil, err
	}
	if targetCheck != nil {
		if err := checkTargetLiterals(a.NativeRep().Expr(), targetCheck); err != nil {
			return nil, err
		}
	}
	prg, err := env.Program(a, cel.CostLimit(CostLimitPerExpression), cel.EvalOptions(cel.OptPartialEval))
	if err != nil {
		return nil, err
	}
	root := a.NativeRep().Expr()
	return &celProgram{src: src, prg: prg, roles: readsRoles(root), person: readsPerson(root), byRole: mayBe(root, true, true) && !mayBe(root, true, false)}, nil
}

// targetCheck checks the values of one matchesTarget call; see compileWhen.
type targetCheck func(field string, values []string, dynamic bool) error

// checkTargetLiterals calls check for each matchesTarget call with a literal field: with the string literals of its
// list, and whether the list holds anything else.
func checkTargetLiterals(root ast.Expr, check targetCheck) error {
	var problem error
	ast.PreOrderVisit(root, ast.NewExprVisitor(func(e ast.Expr) {
		if problem != nil || e.Kind() != ast.CallKind {
			return
		}
		call := e.AsCall()
		if n := call.FunctionName(); n != matchesTargetAllow && n != matchesTargetRestrictive {
			return
		}
		as := call.Args()
		if len(as) != 3 || as[1].Kind() != ast.LiteralKind {
			return
		}
		field, ok := as[1].AsLiteral().(types.String)
		if !ok {
			return
		}
		if as[2].Kind() != ast.ListKind {
			problem = check(string(field), nil, true)
			return
		}
		var values []string
		dynamic := false
		for _, el := range as[2].AsList().Elements() {
			s, ok := types.String(""), false
			if el.Kind() == ast.LiteralKind {
				s, ok = el.AsLiteral().(types.String)
			}
			if !ok {
				dynamic = true
				continue
			}
			values = append(values, string(s))
		}
		problem = check(string(field), values, dynamic)
	}))
	return problem
}

// checkWhenAST refuses comprehension variables that shadow a descriptor variable and, unless exactOps, reads of
// args.<field> without a has() or `in` guard for that field somewhere in the expression. args[<non-literal>] can't be
// checked and is refused too.
func checkWhenAST(root ast.Expr, exactOps bool) error {
	guarded := map[string]bool{}
	var used []string
	var problem error
	isArgs := func(e ast.Expr) bool { return e.Kind() == ast.IdentKind && e.AsIdent() == "args" }
	literal := func(e ast.Expr) (string, bool) {
		if e.Kind() != ast.LiteralKind {
			return "", false
		}
		s, ok := e.AsLiteral().(types.String)
		return string(s), ok
	}
	ast.PreOrderVisit(root, ast.NewExprVisitor(func(e ast.Expr) {
		switch e.Kind() {
		case ast.ComprehensionKind:
			c := e.AsComprehension()
			for _, v := range []string{c.IterVar(), c.IterVar2()} {
				if v != "" && slices.Contains(celVariables, v) && problem == nil {
					problem = fmt.Errorf("the comprehension variable %s shadows a descriptor variable", v)
				}
			}
		case ast.SelectKind:
			sel := e.AsSelect()
			if !isArgs(sel.Operand()) {
				return
			}
			if sel.IsTestOnly() {
				guarded[sel.FieldName()] = true
			} else {
				used = append(used, sel.FieldName())
			}
		case ast.CallKind:
			call := e.AsCall()
			as := call.Args()
			switch call.FunctionName() {
			case operators.Index:
				if len(as) == 2 && isArgs(as[0]) {
					if f, ok := literal(as[1]); ok {
						used = append(used, f)
					} else if !exactOps && problem == nil {
						problem = errors.New("args[...] with a computed key is allowed only in rules limited to exact op ids")
					}
				}
			case operators.In:
				if len(as) == 2 && isArgs(as[1]) {
					if f, ok := literal(as[0]); ok {
						guarded[f] = true
					}
				}
			}
		}
	}))
	if problem != nil {
		return problem
	}
	if exactOps {
		return nil
	}
	for _, f := range used {
		if !guarded[f] {
			return fmt.Errorf("args.%s is read without has(args.%s): the rule is not limited to exact op ids", f, f)
		}
	}
	return nil
}

// whenResult is the outcome of evaluating a `when`.
type whenResult int

const (
	whenFalse whenResult = iota
	whenTrue
	whenFailed     // evaluation error (e.g. a missing args key): fails closed by the rule's outcome
	whenOverBudget // the cost limit was hit: fails closed by the rule's outcome
)

// eval runs the program and returns the result and the cost spent.
func (p *celProgram) eval(act *celActivation, budget uint64) (whenResult, uint64) {
	if budget == 0 {
		return whenOverBudget, 0
	}
	out, det, err := p.prg.Eval(act.vars)
	var spent uint64
	if det != nil && det.ActualCost() != nil {
		spent = *det.ActualCost()
	}
	if err != nil {
		var ec interpreter.EvalCancelledError
		if errors.As(err, &ec) && ec.Cause == interpreter.CostLimitExceeded {
			return whenOverBudget, spent
		}
		return whenFailed, spent
	}
	if spent > budget {
		return whenOverBudget, spent
	}
	b, ok := out.(types.Bool)
	if !ok {
		return whenFailed, spent
	}
	if b {
		return whenTrue, spent
	}
	return whenFalse, spent
}

// celActivation holds the variables of one descriptor, built once per decision.
type celActivation struct {
	vars any
}

// rolesUnknown marks principal.roles as unknown instead of empty: an agent of the workspace has no role, and an empty list would
// let it past a rule such as !("admin" in principal.roles) as well as past "member" in principal.roles. A condition whose outcome
// depends on the roles then can't be evaluated and fails closed by the rule's outcome.
var rolesUnknown = cel.AttributePattern("principal").QualString("roles")

func newActivation(d *core.Descriptor) *celActivation {
	c := d.Connection
	vars := map[string]any{
		"workspace": string(d.Workspace),
		"connection": celConnection{
			ID: string(c.ID), Connector: c.Connector, Env: c.Env, Scope: c.Scope,
			Owner: string(c.Owner), Access: c.Access,
			Broker: celBroker{Group: string(c.Broker.Group), Labels: nonNilMap(c.Broker.Labels), Assurance: c.Broker.Assurance},
		},
		"tier":    string(d.Tier),
		"action":  string(d.Action),
		"op":      celOp{},
		"http":    celHTTP{},
		"graphql": celGraphQL{},
		"mcp":     celMCP{},
		"args":    normaliseArgs(d.Args),
		"targets": nonNilTargets(d.Targets),
		"principal": celPrincipal{
			ID: string(d.Principal.ID), Kind: string(d.Principal.Kind), Level: string(d.Principal.Level),
			Roles: nonNil(d.Principal.Roles), Chain: chainStrings(d.Principal.Chain), Root: string(d.Principal.Root()),
			ClientID: d.Principal.ClientID, DPoP: d.Principal.DPoP, App: d.Principal.App,
			Of: d.Principal.Of(),
		},
		"session": celSession{
			ID: string(d.Session.ID), Taint: string(d.Session.Taint), ConfMax: d.Session.ConfMax,
			ReadSources: nonNil(d.Session.ReadSources),
		},
		"now": d.Now.UTC(),
		"ctx": celCtx{Watch: d.Ctx != nil && d.Ctx.Watch},
	}
	if o := d.Op; o != nil {
		vars["op"] = celOp{ID: o.ID, Version: int64(o.Version), Kind: o.Kind, Risk: int64(o.Risk),
			Effects: nonNil(o.Effects), Flow: nonNil(o.Flow), Resource: o.Resource, Wire: o.Wire,
			Known: o.Known(), ClassifiedBy: classifiedBy(*o)}
	}
	if h := d.HTTP; h != nil {
		vars["http"] = celHTTP{Method: h.Method, PathTemplate: h.PathTemplate, Path: h.Path}
	}
	if g := d.GraphQL; g != nil {
		vars["graphql"] = celGraphQL{Type: g.Type, Roots: nonNil(g.Roots), OperationName: g.OperationName}
	}
	if m := d.MCP; m != nil {
		vars["mcp"] = celMCP{Server: m.Server, Tool: m.Tool, DefinitionHash: m.DefinitionHash, Class: m.Class}
	}
	if d.Now.IsZero() {
		vars["now"] = time.Unix(0, 0).UTC()
	}
	vars[hiddenTargets] = vars["targets"]
	if d.Principal.Of() == core.OfWorkspace {
		// PartialVars fails only for a value that is no activation, and a map is one.
		if partial, err := cel.PartialVars(vars, rolesUnknown); err == nil {
			return &celActivation{vars: partial}
		}
	}
	return &celActivation{vars: vars}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilTargets(m map[string][]string) map[string][]string {
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = nonNil(v)
	}
	return out
}

func chainStrings(c core.Chain) []string {
	out := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		out[i] = string(id)
	}
	return out
}

// normaliseArgs converts argument values to types CEL adapts natively: json.Number to int64 or float64, nested maps
// and lists recursively. Values CEL can't represent become null, so a condition on them fails rather than panics.
func normaliseArgs(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normaliseValue(v, 0)
	}
	return out
}

func normaliseValue(v any, depth int) any {
	if depth > 32 {
		return nil
	}
	switch x := v.(type) {
	case nil, string, bool, float64, int64:
		return x
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		if f, err := x.Float64(); err == nil {
			return f
		}
		return nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = normaliseValue(e, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normaliseValue(e, depth+1)
		}
		return out
	case []string:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = e
		}
		return out
	default:
		if f, ok := toFloat(v); ok {
			if f == float64(int64(f)) {
				return int64(f)
			}
			return f
		}
		return nil
	}
}

// whenMayReadLabel reports whether a condition may read the connection's label (whenMayRead), which only documents from
// before connections were held by id can (conditionByID).
func whenMayReadLabel(src string) (bool, error) { return whenMayRead(src, "label") }

// connectionNameFields are the fields of the connection variable that name one connection, or one person's: a
// condition reading them can single out a connection that doesn't exist yet (withoutNames).
var connectionNameFields = []string{"id", "owner"}

// whenMayRead reports whether a condition may read any of the connection variable's fields: it selects one of
// them, or uses the connection variable other than to select another field (passed whole, indexed, or in a
// comprehension), so what it reads can't be told from the syntax.
func whenMayRead(src string, fields ...string) (bool, error) {
	env, err := celEnv(false)
	if err != nil {
		return false, err
	}
	a, iss := env.Parse(src)
	if iss != nil && iss.Err() != nil {
		return false, iss.Err()
	}
	idents := map[int64]bool{} // ids of `connection` identifiers
	other := map[int64]bool{}  // ids of `connection` identifiers that only select a field other than fields
	ast.PreOrderVisit(a.NativeRep().Expr(), ast.NewExprVisitor(func(e ast.Expr) {
		switch e.Kind() {
		case ast.IdentKind:
			if e.AsIdent() == "connection" {
				idents[e.ID()] = true
			}
		case ast.SelectKind:
			sel := e.AsSelect()
			if op := sel.Operand(); op.Kind() == ast.IdentKind && op.AsIdent() == "connection" && !slices.Contains(fields, sel.FieldName()) {
				other[op.ID()] = true
			}
		}
	}))
	for id := range idents {
		if !other[id] {
			return true, nil
		}
	}
	return false, nil
}

// classifiedBy is op.classified_by in CEL: "op" for a typed op call.
func classifiedBy(o core.OpRef) string {
	if o.ClassifiedBy == "" {
		return manifest.ByOp
	}
	return o.ClassifiedBy
}
