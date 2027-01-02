package kit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/pkg/manifest"
)

// This file makes Op[In, Out] an AnyOp: Definition, Invoke, Describe and RenderPreview, plus the definition checks
// (CheckOp, CheckConnector) that the conformance kit and the gateway's catalog run before an op is served.

var opIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9_-]*){2,}$`)

// opMeta is everything derived from an op's types and summary, computed once per (In, Out, summary).
type opMeta struct {
	in, out   *node
	inSchema  json.RawMessage
	outSchema json.RawMessage
	summary   []summaryPart
	computed  []string // the summary's placeholders that are no input field: targets, or a problem (Op.problems)
	problems  []string // definition problems; a non-empty list makes the op unusable

	paginated               bool
	cursor, limit           *field // input
	next, items, completeOK *field // output
	fields                  *field // input projection preset
}

type metaKey struct {
	in, out reflect.Type
	summary string
}

var metaCache sync.Map // metaKey → *opMeta

func (op Op[In, Out]) meta() *opMeta {
	key := metaKey{reflect.TypeFor[In](), reflect.TypeFor[Out](), op.Summary}
	if v, ok := metaCache.Load(key); ok {
		return v.(*opMeta)
	}
	m := buildMeta(key)
	v, _ := metaCache.LoadOrStore(key, m)
	return v.(*opMeta)
}

func buildMeta(k metaKey) *opMeta {
	m := &opMeta{}
	add := func(format string, a ...any) { m.problems = append(m.problems, fmt.Sprintf(format, a...)) }
	if k.in.Kind() != reflect.Struct {
		add("input type %s is not a struct", k.in)
	}
	if k.out.Kind() != reflect.Struct {
		add("output type %s is not a struct", k.out)
	}
	if len(m.problems) > 0 {
		return m
	}
	var err error
	if m.in, err = modelOf(k.in); err != nil {
		add("input: %v", err)
	}
	if m.out, err = modelOf(k.out); err != nil {
		add("output: %v", err)
	}
	if len(m.problems) > 0 {
		return m
	}
	if m.inSchema, err = Schema(k.in); err != nil {
		add("input schema: %v", err)
	}
	if m.outSchema, err = Schema(k.out); err != nil {
		add("output schema: %v", err)
	}
	if m.summary, err = parseSummary(k.summary); err != nil {
		add("%v", err)
	} else {
		var bad []string
		bad, m.computed = checkSummary(m.summary, m.in)
		m.problems = append(m.problems, bad...)
	}
	if strings.TrimSpace(k.summary) == "" {
		add("summary is empty")
	}
	m.problems = append(m.problems, inputDocs("input", m.in)...)
	// Decoding folds aliases of the input object only (foldAliases): one deeper, or in the output, would never fold,
	// and both names would pass.
	m.problems = append(m.problems, deepAliases("input", m.in, true)...)
	m.problems = append(m.problems, deepAliases("output", m.out, false)...)
	for _, f := range m.in.fields {
		if f.tags.target && !scalarish(f.t) {
			add("target field %s is not a scalar or a list of scalars", f.name)
		}
		if f.t.rt == reflect.TypeFor[Fields]() && f.name == "fields" {
			m.fields = f
		}
	}
	m.problems = append(m.problems, viewOmitempty("output", m.out)...)
	m.problems = append(m.problems, truncatedFields("output", m.out)...)
	if m.out.byName["complete"] != nil || m.out.byName["incomplete"] != nil || m.out.byName["omitted"] != nil {
		// Every page says why it is not complete the same way (a list of every reason, not the first one met), and
		// Invoke checks it: the output embeds kit.PageState, whose fields these are.
		if !reflect.PointerTo(m.out.rt).Implements(pageStaterType) || !fromPageState(m.out) {
			add("output has complete, omitted or incomplete fields of its own: embed kit.PageState (kit.Page does)")
		}
	}

	m.cursor, m.limit = m.in.byName["cursor"], m.in.byName["limit"]
	m.next, m.items, m.completeOK = m.out.byName["next"], m.out.byName["items"], m.out.byName["complete"]
	switch {
	case m.cursor != nil && m.next != nil:
		m.paginated = true
		if m.cursor.t.kind != kString || m.cursor.t.nullable || m.next.t.kind != kString || m.next.t.nullable {
			add("pagination: input cursor and output next must be strings")
		}
		if m.items == nil || m.items.t.kind != kArray {
			add("pagination: output has no items list")
		}
		if m.completeOK == nil || m.completeOK.t.kind != kBool || m.completeOK.t.nullable {
			add("pagination: output has no complete flag")
		}
		if m.limit != nil && m.limit.t.kind != kInt {
			add("pagination: input limit must be an integer")
		}
	case m.cursor != nil:
		add("input has a cursor but the output has no next: return kit.Page")
	case m.next != nil && m.items != nil:
		add("output is a page but the input has no cursor: embed kit.PageInput")
	}
	return m
}

func scalarish(n *node) bool {
	if n.kind == kArray {
		n = n.elem
	}
	switch n.kind {
	case kString, kInt, kUint, kBool:
		return true
	}
	return false
}

// inputDocs lists input fields without a description, at any depth.
func inputDocs(path string, n *node) []string {
	var out []string
	switch n.kind {
	case kObject:
		for _, f := range n.fields {
			p := path + "." + f.name
			if f.doc == "" {
				out = append(out, "input field "+p+" has no description (doc tag)")
			}
			out = append(out, inputDocs(p, f.t)...)
		}
	case kArray, kMap:
		out = append(out, inputDocs(path+"[]", n.elem)...)
	}
	return out
}

// truncatedFields lists output fields named truncated that are not the one rule's (Truncated), and Truncated values
// under any other name (or in a list or map, where no sibling fields are): of another type,
// without omitempty, or with another description, so every object says a cut the same way.
func truncatedFields(path string, n *node) []string {
	var out []string
	switch n.kind {
	case kObject:
		for _, f := range n.fields {
			p := path + "." + f.name
			isCut := f.t.rt == truncatedType
			if f.name == "truncated" && (!isCut || !f.omitempty || f.doc != TruncatedDoc) {
				out = append(out, "output field "+p+" is not a kit.Truncated with omitempty and kit.TruncatedDoc as its doc")
			}
			if isCut && f.name != "truncated" {
				out = append(out, "output field "+p+" is a kit.Truncated not named truncated")
			}
			if !isCut {
				out = append(out, truncatedFields(p, f.t)...)
			}
		}
	case kArray, kMap:
		if n.elem.rt == truncatedType {
			out = append(out, "output "+path+"[] holds kit.Truncated values outside an object")
		}
		out = append(out, truncatedFields(path+"[]", n.elem)...)
	}
	return out
}

var (
	truncatedType  = reflect.TypeFor[Truncated]()
	pageStateType  = reflect.TypeFor[PageState]()
	pageStaterType = reflect.TypeFor[pageStater]()
)

// fromPageState reports whether the output's complete, omitted and incomplete fields are the embedded PageState's
// (the same names declared again on the output would shadow it).
func fromPageState(n *node) bool {
	for _, name := range []string{"complete", "omitted", "incomplete"} {
		f := n.byName[name]
		if f == nil || len(f.index) < 2 || n.rt.FieldByIndex(f.index[:len(f.index)-1]).Type != pageStateType {
			return false
		}
	}
	return true
}

// checkCuts reports a truncated key that names no field of its object (a connector bug: a client could not find
// the field the cut is about), with the path of the first.
func checkCuts(v reflect.Value, n *node, path string) error {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	switch n.kind {
	case kObject:
		if v.Kind() != reflect.Struct {
			return nil
		}
		for _, f := range n.fields {
			fv := v.FieldByIndex(f.index)
			if f.t.rt == truncatedType {
				for _, k := range fv.MapKeys() {
					if s, ok := n.byName[k.String()]; !ok || s == f {
						return &CallError{Code: problem.Internal, Reason: "output " + path + ".truncated names a field its object doesn't have"}
					}
				}
				continue
			}
			if err := checkCuts(fv, f.t, path+"."+f.name); err != nil {
				return err
			}
		}
	case kArray:
		if v.Kind() != reflect.Slice && v.Kind() != reflect.Array {
			return nil
		}
		for i := range v.Len() {
			if err := checkCuts(v.Index(i), n.elem, path+"[]"); err != nil {
				return err
			}
		}
	case kMap:
		if v.Kind() != reflect.Map {
			return nil
		}
		iter := v.MapRange()
		for iter.Next() {
			if err := checkCuts(iter.Value(), n.elem, path+"[]"); err != nil {
				return err
			}
		}
	}
	return nil
}

// viewOmitempty lists output fields with a view tag that would show as zero values when hidden.
func viewOmitempty(path string, n *node) []string {
	var out []string
	switch n.kind {
	case kObject:
		for _, f := range n.fields {
			p := path + "." + f.name
			if f.tags.view != "" && !f.omitempty && !f.t.nullable {
				out = append(out, "output field "+p+" has a view tag but no omitempty")
			}
			out = append(out, viewOmitempty(p, f.t)...)
		}
	case kArray, kMap:
		out = append(out, viewOmitempty(path+"[]", n.elem)...)
	}
	return out
}

// Definition returns the op's catalog description. Schemas are nil when the op's types are invalid (CheckOp).
func (op Op[In, Out]) Definition() Definition {
	m := op.meta()
	return Definition{
		ID: op.ID, Version: op.Version, Title: op.Title, Summary: op.Summary,
		InputSchema: bytes.Clone(m.inSchema), OutputSchema: bytes.Clone(m.outSchema),
	}
}

func (op Op[In, Out]) usable(ctx Ctx) (*opMeta, error) {
	m := op.meta()
	if len(op.problems()) > 0 {
		return nil, &CallError{Code: problem.Internal, Reason: "op definition is invalid"}
	}
	if ctx == nil {
		return nil, &CallError{Code: problem.Internal, Reason: "nil Ctx"}
	}
	return m, nil
}

// Invoke validates input, opens a sealed cursor, runs the op, seals the next cursor and projects the output.
// Errors from Run are returned unchanged (*Error from the service, *CallError from the kit, or a connector's own).
func (op Op[In, Out]) Invoke(ctx Ctx, raw json.RawMessage) (any, error) {
	m, err := op.usable(ctx)
	if err != nil {
		return nil, err
	}
	if op.Run == nil {
		return nil, ErrNoRun
	}
	in, err := decodeInput[In](m.in, raw)
	if err != nil {
		return nil, err
	}
	var aad []byte
	byTool := ByTool(ctx)
	if m.paginated {
		h, err := argsHash(in.generic)
		if err != nil {
			return nil, invalidInput("input can't be hashed")
		}
		aad = cursorAAD(op.ID, op.Version, ctx.Connection().ID, h)
		iv := reflect.ValueOf(&in.value).Elem()
		if m.limit != nil && iv.FieldByIndex(m.limit.index).Int() < 0 {
			return nil, invalidInput("input.limit: must not be negative")
		}
		cur := iv.FieldByIndex(m.cursor.index)
		if cur.String() != "" {
			sealer, ok := ctx.(CursorSealer)
			if !ok {
				return nil, ErrNoCursorSealer
			}
			svc, err := openCursor(sealer, cur.String(), byTool, aad)
			if err != nil {
				return nil, err
			}
			cur.SetString(svc)
		}
	}
	out, err := op.Run(ctx, in.value)
	if err != nil {
		return nil, err
	}
	ov := reflect.ValueOf(&out).Elem()
	if err := checkCuts(ov, m.out, "output"); err != nil {
		return nil, err
	}
	rest := "" // the cursor that a declared read's page is given without
	if m.paginated {
		next := ov.FieldByIndex(m.next.index)
		if _, one := ctx.(OnePage); one && next.String() != "" {
			rest = next.String()
			next.SetString("")
			ov.FieldByIndex(m.completeOK.index).SetBool(false)
		}
		if next.String() != "" {
			sealer, ok := ctx.(CursorSealer)
			if !ok {
				return nil, ErrNoCursorSealer
			}
			sealed, err := sealCursor(sealer, next.String(), byTool, aad)
			if err != nil {
				return nil, err
			}
			next.SetString(sealed)
			// The call's record of minted cursors (pkg/issued): screening exempts this cursor, and only one minted
			// here, so a service string shaped like a cursor is still screened as text.
			issued.Mint(ctx, sealed)
			ov.FieldByIndex(m.completeOK.index).SetBool(false)
		}
		if items := ov.FieldByIndex(m.items.index); items.Kind() == reflect.Slice && items.IsNil() {
			items.Set(reflect.MakeSlice(items.Type(), 0, 0))
		}
	}
	if ps, ok := any(&out).(pageStater); ok {
		next := rest
		if m.next != nil && rest == "" {
			next = ov.FieldByIndex(m.next.index).String()
		}
		if err := checkPageState(ps.pageState(), next); err != nil {
			return nil, err
		}
	}
	if m.fields != nil {
		preset := Fields(reflect.ValueOf(in.value).FieldByIndex(m.fields.index).String())
		project(ov, m.out, preset.level())
	}
	// The file references this output carries, on the call's record (pkg/issued): screening treats their
	// arguments as the download op's input, and only these.
	MintRefs(ctx, out)
	return out, nil
}

// CanonicalInput implements InputCanonicalizer: the input with its aliases folded, validated like Describe's. An op
// without alias fields returns it unchanged.
func (op Op[In, Out]) CanonicalInput(raw json.RawMessage) (json.RawMessage, error) {
	m := op.meta()
	if len(op.problems()) > 0 {
		return nil, &CallError{Code: problem.Internal, Reason: "op definition is invalid"}
	}
	if !m.in.hasAliases() {
		return raw, nil
	}
	in, err := decodeInput[In](m.in, raw)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(in.generic)
	if err != nil {
		return nil, invalidInput("input can't be re-encoded")
	}
	return b, nil
}

// InputAliases maps each alias_of input field to the field it names (JSON names); nil when there is none or the
// definition is invalid.
func (op Op[In, Out]) InputAliases() map[string]string {
	m := op.meta()
	if len(m.problems) > 0 {
		return nil
	}
	return m.in.aliases()
}

// Describe validates input and returns the summary, the canonical targets and the arguments with sensitive fields
// redacted, without running the op. Canonicalisers may look values up through ctx.
func (op Op[In, Out]) Describe(ctx Ctx, raw json.RawMessage) (Described, error) {
	m, err := op.usable(ctx)
	if err != nil {
		return Described{}, err
	}
	in, err := decodeInput[In](m.in, raw)
	if err != nil {
		return Described{}, err
	}
	args := redact(m.in, in.generic).(map[string]any)
	d := Described{
		Targets: map[string][]string{},
		Args:    args,
	}
	for _, f := range m.in.fields {
		if !f.tags.target {
			continue
		}
		if err := op.addTargets(ctx, d.Targets, f.name, targetValues(in.generic[f.name])); err != nil {
			return Described{}, err
		}
	}
	if op.RuleFields != nil {
		rf := op.RuleFields(in.value)
		for _, k := range sortedKeys(rf) {
			if err := op.addTargets(ctx, d.Targets, k, rf[k]); err != nil {
				return Described{}, err
			}
		}
	}
	// Rendered from the redacted input: a second guard behind the definition check that summary fields are scalars and never
	// sensitive.
	d.Summary = renderSummary(m.summary, args, m.computed, d.Targets, ctx.Connection().Label)
	return d, nil
}

func (op Op[In, Out]) addTargets(ctx Ctx, into map[string][]string, name string, values []string) error {
	canon := op.Targets[name]
	for _, v := range values {
		if v == "" {
			continue
		}
		c := v
		if canon != nil {
			var err error
			c, err = canon(ctx, v)
			var se *Error
			if errors.As(err, &se) && (se.Class == ErrTransient || se.Class == ErrRateLimited) {
				// A lookup that may succeed later is retryable, not a permanent refusal.
				return se
			}
			if _, ok := IsNotInTarget(err); ok {
				// 25 Binding: the lookup answered and found the file outside the target: file_not_in_target.
				return err
			}
			if err != nil || c == "" {
				return &CallError{Code: problem.TargetUnresolved, Reason: "target " + name + " could not be resolved"}
			}
		}
		if !slices.Contains(into[name], c) {
			into[name] = append(into[name], c)
		}
	}
	if len(into[name]) > 0 {
		slices.Sort(into[name])
	}
	return nil
}

func targetValues(v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, show(e))
		}
		return out
	default:
		return []string{show(x)}
	}
}

// Redacted replaces the value of a sensitive field in Described.Args.
const Redacted = "‹redacted›"

// redact returns a copy of a generic value with sensitive fields replaced by Redacted.
func redact(n *node, v any) any {
	switch n.kind {
	case kObject:
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		out := make(map[string]any, len(m))
		for k, x := range m {
			f := n.byName[k]
			switch {
			case f == nil:
				out[k] = x
			case f.tags.sensitive:
				out[k] = Redacted
			default:
				out[k] = redact(f.t, x)
			}
		}
		return out
	case kArray:
		arr, ok := v.([]any)
		if !ok {
			return v
		}
		out := make([]any, len(arr))
		for i, x := range arr {
			out[i] = redact(n.elem, x)
		}
		return out
	case kMap:
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		out := make(map[string]any, len(m))
		for k, x := range m {
			out[k] = redact(n.elem, x)
		}
		return out
	}
	return v
}

// RenderPreview validates input and renders the op's preview. Reads have none (ErrNoPreview).
func (op Op[In, Out]) RenderPreview(ctx Ctx, raw json.RawMessage) (Preview, error) {
	m, err := op.usable(ctx)
	if err != nil {
		return Preview{}, err
	}
	if op.Preview == nil {
		return Preview{}, ErrNoPreview
	}
	in, err := decodeInput[In](m.in, raw)
	if err != nil {
		return Preview{}, err
	}
	return op.Preview(ctx, in.value)
}

// internals is what the checks need beyond AnyOp.
type internals interface {
	checkProblems() []string
	hasPreview() bool
	paged() bool
	canonicalizers() Targets
	inputModel() *node
	outputModel() *node
}

// problems are those of the op's types and summary.
func (op Op[In, Out]) problems() []string {
	m := op.meta()
	out := m.problems
	for _, name := range m.computed {
		if op.Targets[name] == nil || op.RuleFields == nil {
			out = append(slices.Clip(out), "summary placeholder {"+name+"} is not an input field, nor a target that RuleFields computes")
		}
	}
	return out
}

func (op Op[In, Out]) checkProblems() []string {
	m := op.meta()
	at := op.ID + "@" + strconv.Itoa(op.Version)
	var out []string
	add := func(s string) { out = append(out, at+": "+s) }
	if !opIDPattern.MatchString(op.ID) {
		add("id must be <connector>.<noun>[.<sub-noun>].<verb> in lower case")
	}
	if op.Version < 1 {
		add("version is a positive integer")
	}
	if strings.TrimSpace(op.Title) == "" {
		add("title is required")
	}
	if op.Run == nil {
		add("Run is required")
	}
	for _, p := range op.problems() {
		add(p)
	}
	if m.in != nil {
		for _, name := range sortedKeys(op.Targets) {
			f := m.in.byName[name]
			if (f == nil || !f.tags.target) && op.RuleFields == nil {
				add("Targets names " + name + ", which is not an input field tagged target")
			}
			if op.Targets[name] == nil {
				add("Targets has a nil canonicaliser for " + name)
			}
		}
	}
	return out
}

func (op Op[In, Out]) hasPreview() bool        { return op.Preview != nil }
func (op Op[In, Out]) paged() bool             { return op.meta().paginated }
func (op Op[In, Out]) canonicalizers() Targets { return op.Targets }
func (op Op[In, Out]) inputModel() *node       { return op.meta().in }
func (op Op[In, Out]) outputModel() *node      { return op.meta().out }

// CheckOp returns the problems of an op definition (empty means valid): id and version, title, input and output
// types (supported, closed, recursive-free), descriptions on every input field, field tags, summary placeholders
// (existing, summary-safe, trimmed long text, never sensitive), targets, pagination shape and projection tags.
func CheckOp(op AnyOp) []string {
	in, ok := op.(internals)
	if !ok {
		return []string{op.Definition().ID + ": not a kit.Op; the kit can't check it"}
	}
	return in.checkProblems()
}

// Canonicalizers returns an op's target canonicalisers (nil for an op that isn't a kit.Op).
func Canonicalizers(op AnyOp) Targets {
	if in, ok := op.(internals); ok {
		return in.canonicalizers()
	}
	return nil
}

// shownScalar reports whether the items at list of an output have a string or number at ptr that no view tag hides.
// Both are JSON pointers through object members.
func shownScalar(n *node, list, ptr string) bool {
	for i, p := range []string{list, ptr} {
		for tok := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
			if p == "" {
				break
			}
			if n == nil || n.byName[tok] == nil || n.byName[tok].tags.view != "" {
				return false
			}
			n = n.byName[tok].t
		}
		if i == 0 && n != nil && n.kind == kArray {
			n = n.elem
		}
	}
	return n != nil && (n.kind == kString || n.kind == kInt || n.kind == kUint || n.kind == kFloat)
}

// CheckConnector checks a connector's Go side against its manifest: ids and majors agree; every Go op has a
// manifest op of the same id and version and the other way round, once each; ids start with "<connector>.";
// writes have a preview and reads none; bind fields are input fields tagged target; an op's item
// version (identity.version) is a string or number every fields preset shows; and every op passes CheckOp.
func CheckConnector(c Connector, m manifest.Manifest) []string {
	var out []string
	if c.ID != m.ID {
		out = append(out, "connector id "+c.ID+" != manifest id "+m.ID)
	}
	if major, _, _ := strings.Cut(m.Version, "."); major != strconv.Itoa(c.Major) {
		out = append(out, "connector major "+strconv.Itoa(c.Major)+" != manifest version "+m.Version)
	}
	mops := map[string]manifest.Op{}
	for _, o := range m.Ops {
		key := o.ID + "@" + strconv.Itoa(o.Version)
		if _, dup := mops[key]; dup {
			out = append(out, "manifest op "+key+" is listed twice")
		}
		mops[key] = o
	}
	seen := map[string]bool{}
	for _, op := range c.Ops {
		d := op.Definition()
		key := d.ID + "@" + strconv.Itoa(d.Version)
		if seen[key] {
			out = append(out, key+": defined twice")
		}
		seen[key] = true
		if !strings.HasPrefix(d.ID, c.ID+".") {
			out = append(out, key+": id must start with "+c.ID+".")
		}
		out = append(out, CheckOp(op)...)
		mo, ok := mops[key]
		if !ok {
			out = append(out, key+": not in the manifest")
			continue
		}
		in, ok := op.(internals)
		if !ok {
			continue
		}
		switch mo.Kind {
		case manifest.KindWrite:
			if !in.hasPreview() {
				out = append(out, key+": a write needs a preview")
			}
		case manifest.KindRead:
			switch {
			case mo.LongRead && !in.hasPreview():
				out = append(out, key+": a long read needs a preview")
			case mo.LongRead && !in.paged():
				out = append(out, key+": a long read has pages")
			case !mo.LongRead && in.hasPreview():
				out = append(out, key+": a read has no preview")
			}
		}
		if id := mo.Identity; id != nil && id.Version != "" && !shownScalar(in.outputModel(), id.List, id.Version) {
			out = append(out, key+": identity.version "+id.Version+" is not a string or number its items show in every fields preset")
		}
		if id := mo.Identity; id != nil && id.TypeAt != "" && !shownScalar(in.outputModel(), id.List, id.TypeAt) {
			out = append(out, key+": identity.type_at "+id.TypeAt+" is not a string its items show in every fields preset")
		}
		if a := mo.AnswersWith; a != nil {
			for _, path := range a.Keep {
				if !hasField(in.outputModel(), path) {
					out = append(out, key+": answers_with keeps "+path+", which is no output field")
				}
			}
		}
		if model := in.inputModel(); model != nil {
			for _, b := range mo.Bind {
				f := model.byName[b]
				switch {
				case f != nil && f.tags.target:
				case model.wireTarget(b):
					// The request carries a target under the service's name (wire=), which the statement binds.
				case f == nil && fileRouteParam(mo, b):
					// A download op's bind lists every path parameter of its file route; a parameter that is not
					// an input field takes its value from the metadata step (Describe's declared reads), not the input.
				default:
					out = append(out, key+": bind field "+b+" is not an input field tagged target")
				}
			}
			for _, c := range mo.CoversWhen {
				if why := model.coversInput(c); why != "" {
					out = append(out, key+": covers_when "+c.Op+": input "+c.Input+" "+why)
				}
			}
			for _, r := range mo.Resolve {
				// A resolved file route parameter is found by the metadata step from bound values on every
				// run; as an input field the caller would choose it, and the approval binds it nowhere.
				if model.byName[r] != nil {
					out = append(out, key+": resolve field "+r+" is an input field")
				}
			}
		}
	}
	for _, key := range sortedKeys(mops) {
		if !seen[key] {
			out = append(out, key+": in the manifest but has no Go op")
		}
	}
	return append(out, checkTrust(c, m)...)
}

// hasField reports whether the object n has a field at path, its names joined by dots.
func hasField(n *node, path string) bool {
	for _, name := range strings.Split(path, ".") {
		for n != nil && n.kind == kArray {
			n = n.elem
		}
		if n == nil || n.kind != kObject || n.byName[name] == nil {
			return false
		}
		n = n.byName[name].t
	}
	return true
}

// coversInput says why c names no part of the input object n a call may leave out or fill in; empty when it does. The
// names inside a map are the service's and can't be checked here: the connector's own test proves them.
func (n *node) coversInput(c manifest.CoversWhen) string {
	var leaf *field
	for _, name := range strings.Split(c.Input, ".") {
		switch n.kind {
		case kObject:
			f := n.byName[name]
			switch {
			case f == nil:
				return "is not an input field"
			case f.tags.aliasOf != "":
				return "is another name of " + f.tags.aliasOf + ": name that"
			case f.tags.sensitive:
				return "is sensitive, so the policy doesn't see its value"
			}
			leaf, n = f, f.t
		case kMap:
			leaf, n = nil, n.elem
		default:
			return "is not an input field"
		}
	}
	for _, v := range c.Not {
		switch {
		case n.kind != kString && n.kind != kAny:
			return "is not a text, so not can't name its values"
		case leaf != nil && n.kind == kString && leaf.checkConstraints("input", v) != nil:
			return "never has the value " + strconv.Quote(v) + " in not"
		}
	}
	return ""
}

// checkTrust checks a connector's AuthorTrust against its manifest: its read op is a read op of the manifest, and
// every op whose field map names authors lists it in its reads, so the lookup is a declared read of that op.
func checkTrust(c Connector, m manifest.Manifest) []string {
	t := c.Trust
	if t == nil {
		return nil
	}
	if t.ReadOp == "" || t.Input == nil || t.Push == nil {
		return []string{"trust: read op, input and push are required"}
	}
	var out []string
	found := false
	for _, o := range m.Ops {
		if o.ID == t.ReadOp {
			found = true
			if o.Kind != manifest.KindRead {
				out = append(out, "trust: "+t.ReadOp+" is not a read op")
			}
		}
	}
	if !found {
		out = append(out, "trust: "+t.ReadOp+" is not in the manifest")
	}
	return out
}

// fileRouteParam reports whether name is a path parameter of a download op's file: true route
// (docs/design/25-files.md#approvals).
func fileRouteParam(op manifest.Op, name string) bool {
	if !manifest.IsDownload(op) {
		return false
	}
	rt, ok := manifest.FileRoute(op)
	if !ok {
		return false
	}
	tpl, err := manifest.ParsePathTemplate(rt.Path)
	return err == nil && slices.Contains(tpl.Params(), name)
}
