package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"pgregory.net/rapid"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// The RLS isolation property (11 Workspace isolation, 17 Testing): random calls of every method of store.Queries,
// discovered by reflection so that queries added later are covered without changing this test, made with workspace A
// never return or change workspace B's rows; made without WithWorkspace they see and change nothing.
//
// Both workspaces are bootstrapped and then every table gets one more row per workspace from a generic seeder that reads
// the catalog (column types, defaults, CHECK patterns and foreign keys), so tables added by later migrations hold
// data too. Ids are random and are fed back as arguments, so a call can try to reach B's rows by id or by B's
// workspace id. Three checks per call:
//
//   - differential: the same call runs in a twin schema holding an exact copy of A's rows and nothing of B. Results
//     (in any shape: rows, counts, ids, booleans, hashes) and errors must be equal, so no result depends on B's data;
//   - markers: a WorkspaceID field other than A, or B's marker in text, bytes or JSON, is a leak (this also reports
//     which field leaked);
//   - digests: B's rows are byte-identical after every example, and A's rows stay identical in both schemas.
func TestRLSIsolationProperty(t *testing.T) {
	ctx := context.Background()
	db, s := openMigrated(t, 4)
	a := bootstrap(t, s, "a")
	b := bootstrap(t, s, "b")
	seeded := seedAll(t, db, []workspaceSeed{{a, "zzrlsazz"}, {b, "zzrlsbzz"}}, 0)
	twinDB, twin := openMigrated(t, 4)
	copyWorkspace(t, db, twinDB, a)
	// Each migrated schema makes up a history (kelso_history), which queries may answer: the twin is the same database's.
	var history string
	if err := db.Admin.QueryRow(ctx, `SELECT `+pgx.Identifier{db.Schema, "kelso_history"}.Sanitize()+`()`).Scan(&history); err != nil {
		t.Fatal(err)
	}
	storetest.SetHistory(t, twinDB, false, history)

	methods := queryMethods(t)
	pool := argPool(t, db, a, b)
	params := queryParams(t)
	argLabel := func(m reflect.Method, i int) string {
		if names := params[m.Name]; i < len(names) && m.Type.In(i+2).Kind() != reflect.Struct {
			return m.Name + "." + names[i]
		}
		return fmt.Sprintf("%s.arg%d", m.Name, i)
	}
	_, cols, _, _ := catalog(t, db)
	nowCols := map[string][]string{} // timestamps the database sets itself differ between the two schemas
	for tb, cs := range cols {
		for _, c := range cs {
			if c.udt == "timestamptz" || c.udt == "timestamp" {
				nowCols[tb] = append(nowCols[tb], c.name)
			}
		}
	}
	digests := func(fail func(string, ...any)) map[string]string {
		out := map[string]string{}
		for name, d := range map[string]struct {
			db     *testkit.DB
			wsp    ids.WorkspaceID
			ignore map[string][]string
		}{"a": {db, a, nowCols}, "b": {db, b, nil}, "twin-a": {twinDB, a, nowCols}, "twin-b": {twinDB, b, nil}} {
			v, err := digest(d.db, seeded, d.wsp, d.ignore)
			if err != nil {
				fail("digest: %v", err)
			}
			out[name] = v
		}
		return out
	}
	if d := digests(t.Fatalf); d["a"] != d["twin-a"] || d["b"] == d["twin-b"] {
		t.Fatal("the twin schema is not a copy of A without B")
	}

	// Control: the marker detector sees B's data when B itself asks, so a pass below isn't vacuous.
	if err := s.WithWorkspace(ctx, b, func(q *store.Queries) error {
		us, err := q.ListUsers(ctx, string(b))
		if err != nil {
			return err
		}
		if leak(reflect.ValueOf(us), a, "zzrlsbzz") == "" {
			t.Fatal("control: B's own users carry no marker and no foreign workspace id")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	calls, succeeded := map[string]int{}, map[string]int{}
	rapid.Check(t, func(rt *rapid.T) {
		before := digests(rt.Fatalf)
		n := rapid.IntRange(1, 6).Draw(rt, "calls")
		for range n {
			m := methods[rapid.IntRange(0, len(methods)-1).Draw(rt, "method")]
			args := make([]reflect.Value, 0, m.Type.NumIn())
			for i := 2; i < m.Type.NumIn(); i++ { // receiver, ctx, then the query's arguments
				args = append(args, gen(rt, m.Type.In(i), pool, argLabel(m, i-2)))
			}
			if rapid.IntRange(0, 4).Draw(rt, "unscoped") == 0 {
				// No WithWorkspace: autocommit on a kelso_app connection without kelso.workspace.
				out := call(m, s.Unscoped(), args)
				if l := leak(out, "", "zzrlsazz", "zzrlsbzz"); l != "" {
					rt.Fatalf("%s without a workspace returned %s", m.Name, l)
				}
				continue
			}
			var got, want string
			_ = s.WithWorkspace(ctx, a, func(q *store.Queries) error {
				out := call(m, q, args)
				if l := leak(out, a, "zzrlsbzz"); l != "" {
					rt.Fatalf("%s with workspace A returned %s", m.Name, l)
				}
				got = canonical(out)
				return errOf(out)
			})
			_ = twin.WithWorkspace(ctx, a, func(q *store.Queries) error {
				out := call(m, q, args)
				want = canonical(out)
				return errOf(out)
			})
			if got != want {
				rt.Fatalf("%s with workspace A depends on B's rows:\n with B:    %s\n without B: %s", m.Name, got, want)
			}
			calls[m.Name]++
			if !strings.HasPrefix(got, "error") {
				succeeded[m.Name]++
			}
		}
		after := digests(rt.Fatalf)
		if after["b"] != before["b"] {
			rt.Fatalf("workspace B's rows changed")
		}
		if after["a"] != after["twin-a"] {
			rt.Fatalf("A's rows diverged between the schemas with and without B")
		}
	})
	var report []string
	for _, m := range methods {
		report = append(report, fmt.Sprintf("%s %d/%d", m.Name, succeeded[m.Name], calls[m.Name]))
	}
	t.Logf("calls that succeeded per method (succeeded/called): %s", strings.Join(report, ", "))

	// Unscoped calls never change A either; A's own calls may. Checked separately so the property above stays simple.
	t.Run("unscoped changes nothing", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			before := digests(rt.Fatalf)
			m := methods[rapid.IntRange(0, len(methods)-1).Draw(rt, "method")]
			args := []reflect.Value{}
			for i := 2; i < m.Type.NumIn(); i++ {
				args = append(args, gen(rt, m.Type.In(i), pool, argLabel(m, i-2)))
			}
			call(m, s.Unscoped(), args)
			if after := digests(rt.Fatalf); !maps.Equal(before, after) {
				rt.Fatalf("%s without a workspace changed rows", m.Name)
			}
		})
	})
}

// copyWorkspace copies every row of ten from one schema to another (same migrations), in foreign key order, as the
// owner: the twin holds A's rows byte for byte and nothing of B. Triggers don't fire (session_replication_role
// replica): the rows already passed them once, and a copy must not change or refuse them.
func copyWorkspace(t *testing.T, from, to *testkit.DB, wsp ids.WorkspaceID) {
	t.Helper()
	ctx := context.Background()
	tables, _, fks, _ := catalog(t, from)
	tx, err := from.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	for _, tb := range topo(tables, fks) {
		q := fmt.Sprintf(`INSERT INTO %s OVERRIDING SYSTEM VALUE SELECT * FROM %s WHERE workspace_id = $1`,
			pgx.Identifier{to.Schema, tb}.Sanitize(), pgx.Identifier{from.Schema, tb}.Sanitize())
		if _, err := tx.Exec(ctx, q, string(wsp)); err != nil {
			t.Fatalf("copy %s: %v", tb, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestSeederIgnoresTheOrderOfRules: the seeder fills every table whichever of the table's rules it meets first. The
// database promises no order, and a value chosen by the first rule that names a column can break the table's other rules.
func TestSeederIgnoresTheOrderOfRules(t *testing.T) {
	db, s := openMigrated(t, 4)
	_, _, _, checks := catalog(t, db)
	most := 0
	for _, ck := range checks {
		most = max(most, len(ck))
	}
	for first := range most {
		t.Run(fmt.Sprintf("rule %d first", first), func(t *testing.T) {
			seedAll(t, db, []workspaceSeed{{bootstrap(t, s, fmt.Sprintf("order%d", first)), "zzrlsazz"}}, first)
		})
	}
}

var canonStart = time.Now().Add(-time.Minute)

// canonical renders call results so that equal data gives equal text: pointers by value, byte slices in hex,
// slices of rows as sorted multisets (row order of unordered queries may differ), times set by now() during the
// test as "now" (the two schemas stamp them separately), and errors by SQLSTATE or message.
func canonical(out []reflect.Value) string {
	if err := errOf(out); err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			return "error " + pg.Code
		}
		return "error " + err.Error()
	}
	parts := make([]string, 0, len(out)-1)
	for _, v := range out[:len(out)-1] {
		parts = append(parts, canon(v))
	}
	return strings.Join(parts, " | ")
}

func canon(v reflect.Value) string {
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return "nil"
		}
		return canon(v.Elem())
	case reflect.Struct:
		if tm, ok := v.Interface().(time.Time); ok {
			if tm.After(canonStart) && tm.Before(time.Now().Add(time.Minute)) {
				return "now"
			}
			return tm.UTC().Format(time.RFC3339Nano)
		}
		fields := make([]string, 0, v.NumField())
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fields = append(fields, v.Type().Field(i).Name+":"+canon(v.Field(i)))
			}
		}
		return "{" + strings.Join(fields, " ") + "}"
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return "0x" + hex.EncodeToString(bytesOf(v))
		}
		items := make([]string, v.Len())
		for i := range items {
			items[i] = canon(v.Index(i))
		}
		slices.Sort(items)
		return "[" + strings.Join(items, ", ") + "]"
	case reflect.String:
		return strconv.Quote(v.String())
	}
	return fmt.Sprint(v.Interface())
}

func bootstrap(t *testing.T, s *store.Store, handle string) ids.WorkspaceID {
	t.Helper()
	p := validParams()
	p.OwnerHandle, p.OwnerName = handle, "zzrls"+handle+"zz"
	res, err := s.Bootstrap(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return res.WorkspaceID
}

// queryMethods returns every query method of *store.Queries: exported, taking a context first, returning an error
// last. The count must match the "-- name:" entries of queries/*.sql, so reflection really sees every query.
func queryMethods(t *testing.T) []reflect.Method {
	t.Helper()
	typ := reflect.TypeFor[*store.Queries]()
	ctxType := reflect.TypeFor[context.Context]()
	errType := reflect.TypeFor[error]()
	var out []reflect.Method
	for i := range typ.NumMethod() {
		m := typ.Method(i)
		mt := m.Type
		if mt.NumIn() < 2 || mt.In(1) != ctxType || mt.NumOut() == 0 || mt.Out(mt.NumOut()-1) != errType {
			continue // WithTx and other non-query helpers
		}
		out = append(out, m)
	}
	files, err := filepath.Glob(filepath.Join("queries", "*.sql"))
	if err != nil {
		t.Fatal(err)
	}
	declared := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		declared += len(queryName.FindAllString(string(b), -1))
	}
	if len(out) != declared || len(out) == 0 {
		t.Fatalf("reflection found %d query methods, queries/*.sql declares %d", len(out), declared)
	}
	return out
}

func call(m reflect.Method, q *store.Queries, args []reflect.Value) []reflect.Value {
	in := append([]reflect.Value{reflect.ValueOf(q), reflect.ValueOf(context.Background())}, args...)
	return m.Func.Call(in)
}

func errOf(out []reflect.Value) error {
	if e, ok := out[len(out)-1].Interface().(error); ok {
		return e
	}
	return nil
}

// leak walks a value and describes the first sign of foreign data: a WorkspaceID field other than own (any WorkspaceID
// when own is ""), or a string or byte slice containing one of the markers. "" means clean.
func leak(v any, own ids.WorkspaceID, markers ...string) string {
	var walk func(v reflect.Value, path string) string
	walk = func(v reflect.Value, path string) string {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return ""
			}
			return walk(v.Elem(), path)
		case reflect.Struct:
			for i := range v.NumField() {
				f := v.Type().Field(i)
				if !f.IsExported() {
					continue
				}
				fv := v.Field(i)
				if f.Name == "WorkspaceID" && fv.Kind() == reflect.String && fv.String() != "" && fv.String() != string(own) {
					return path + ".WorkspaceID = " + fv.String()
				}
				if l := walk(fv, path+"."+f.Name); l != "" {
					return l
				}
			}
		case reflect.Slice, reflect.Array:
			if v.Type().Elem().Kind() == reflect.Uint8 {
				b := bytesOf(v)
				for _, m := range markers {
					if bytes.Contains(b, []byte(m)) {
						return path + " contains " + m
					}
				}
				return ""
			}
			for i := range v.Len() {
				if l := walk(v.Index(i), fmt.Sprintf("%s[%d]", path, i)); l != "" {
					return l
				}
			}
		case reflect.String:
			for _, m := range markers {
				if strings.Contains(v.String(), m) {
					return path + " contains " + m
				}
			}
		}
		return ""
	}
	switch x := v.(type) {
	case []reflect.Value:
		for i, r := range x {
			if l := walk(r, fmt.Sprintf("result%d", i)); l != "" {
				return l
			}
		}
		return ""
	case reflect.Value:
		return walk(x, "value")
	}
	return walk(reflect.ValueOf(v), "value")
}

func bytesOf(v reflect.Value) []byte {
	if v.Kind() == reflect.Slice {
		return v.Bytes()
	}
	b := make([]byte, v.Len())
	for i := range b {
		b[i] = byte(v.Index(i).Uint())
	}
	return b
}

// pool holds the values calls are made with. Workspace arguments (the first positional string and WorkspaceID fields,
// by sqlc's convention) are A's workspace id three times in four and B's otherwise. Other strings come from A's ids,
// B's ids, enum values and arbitrary text. B's markers are not in it, so a marker in a result can only come from
// B's rows.
type pool struct {
	workspaces, aIDs, bIDs, enums []string
	bytes                         [][]byte
}

func argPool(t *testing.T, db *testkit.DB, a, b ids.WorkspaceID) pool {
	t.Helper()
	p := pool{
		workspaces: []string{string(a), string(a), string(a), string(b)},
		enums: []string{"", "owner", "admin", "member", "next", "active", "retiring", "disabled", "data", "token-sign",
			"grant-sign", "log-sign", "mac", "workspace", "a", "b", "alice", string(a), string(b)},
		bytes: [][]byte{nil, {}, []byte("x"), make([]byte, 32)},
	}
	rows, err := db.Admin.Query(context.Background(), `
		SELECT table_name::text FROM information_schema.columns
		WHERE table_schema = $1 AND column_name = 'id' AND data_type = 'text'
		ORDER BY table_name`, db.Schema)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		tables = append(tables, s)
	}
	rows.Close()
	for _, tb := range tables {
		for _, side := range []struct {
			wsp ids.WorkspaceID
			dst *[]string
		}{{a, &p.aIDs}, {b, &p.bIDs}} {
			r, err := db.Admin.Query(context.Background(), `SELECT id FROM `+pgx.Identifier{tb}.Sanitize()+` WHERE workspace_id = $1`, string(side.wsp))
			if err != nil {
				t.Fatal(err)
			}
			for r.Next() {
				var s string
				_ = r.Scan(&s)
				*side.dst = append(*side.dst, s)
			}
			r.Close()
		}
	}
	return p
}

var genNow = time.Now().UTC().Truncate(time.Second)

// queryParams maps each query to its parameter names in order of first appearance, which is the order of sqlc's
// positional arguments (when sqlc makes a Params struct instead, its field names are used).
func queryParams(t *testing.T) map[string][]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("queries", "*.sql"))
	if err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`@(\w+)|sqlc\.n?arg\((\w+)\)`)
	out := map[string][]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		locs := queryName.FindAllStringSubmatchIndex(text, -1)
		for i, loc := range locs {
			end := len(text)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			var names []string
			for _, m := range param.FindAllStringSubmatch(stripComments(text[loc[1]:end]), -1) {
				n := m[1] + m[2]
				if !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
			out[text[loc[2]:loc[3]]] = names
		}
	}
	return out
}

// hint normalizes the last part of a label ("Method.user_id", "Method.arg0.UserID[1]") to "userid".
func hint(label string) string {
	if i := strings.LastIndexByte(label, '.'); i >= 0 {
		label = label[i+1:]
	}
	if i := strings.IndexByte(label, '['); i >= 0 {
		label = label[:i]
	}
	return strings.ToLower(strings.ReplaceAll(label, "_", ""))
}

// idPrefix guesses the id prefix a parameter expects, from its name and the method name.
func idPrefix(label, h string) string {
	switch h {
	case "userid":
		return "usr_"
	case "roleid":
		return "rol_"
	}
	for _, kw := range []struct{ word, prefix string }{
		{"RoleBinding", "rbd_"}, {"WorkspaceKey", "key_"}, {"User", "usr_"}, {"Role", "rol_"},
	} {
		if strings.Contains(label, kw.word) {
			return kw.prefix
		}
	}
	return ""
}

// genString draws a string that fits the parameter's name where the name says what it is, so that calls reach
// rows (and creates succeed) often enough to matter; the per-method success counts are logged.
func genString(rt *rapid.T, p pool, label string) string {
	h := hint(label)
	pick := func(xs []string) string { return rapid.SampledFrom(xs).Draw(rt, label) }
	switch {
	case h == "workspaceid":
		return pick(p.workspaces)
	case h == "purpose":
		return pick([]string{"data", "token-sign", "grant-sign", "log-sign", "mac", "credential"})
	case h == "status":
		return pick([]string{"next", "active", "retiring", "disabled", "destroyed"})
	case h == "name" || h == "rolename":
		return pick([]string{"owner", "admin", "approver", "member", "auditor", "custom-" + randomID()[:6]})
	case h == "handle":
		return pick([]string{"a", "b", "alice", "new-" + randomID()[:6]})
	case h == "scope":
		return pick([]string{"workspace", "connection:con_x"})
	case h == "id" || strings.HasSuffix(h, "id"):
		switch rapid.IntRange(0, 9).Draw(rt, label+".kind") {
		case 0, 1, 2, 3, 4:
			return withPrefix(rt, p.aIDs, idPrefix(label, h), label)
		case 5, 6:
			return withPrefix(rt, p.bIDs, idPrefix(label, h), label)
		case 7, 8:
			pre := idPrefix(label, h)
			if pre == "" {
				pre = strings.SplitAfterN(pick(p.aIDs), "_", 2)[0]
			}
			return ids.New(ids.Prefix(pre)) // fresh: lets creates succeed
		default:
			return rapid.StringN(0, 12, -1).Draw(rt, label)
		}
	}
	switch rapid.IntRange(0, 5).Draw(rt, label+".kind") {
	case 0, 1:
		return pick(p.aIDs)
	case 2:
		return pick(p.bIDs)
	case 3, 4:
		return pick(p.enums)
	default:
		return rapid.StringN(0, 12, -1).Draw(rt, label)
	}
}

// withPrefix picks an id with the prefix from xs (any id when no prefix is known or none matches).
func withPrefix(rt *rapid.T, xs []string, prefix, label string) string {
	var match []string
	for _, x := range xs {
		if prefix != "" && strings.HasPrefix(x, prefix) {
			match = append(match, x)
		}
	}
	if len(match) == 0 {
		match = xs
	}
	return rapid.SampledFrom(match).Draw(rt, label)
}

// gen draws a value of typ: strings from the pool or arbitrary, small integers, times around now, JSON documents,
// nil or a value for pointers, short slices, and structs (sqlc Params) field by field.
func gen(rt *rapid.T, typ reflect.Type, p pool, label string) reflect.Value {
	switch typ {
	case reflect.TypeFor[time.Time]():
		return reflect.ValueOf(rapid.SampledFrom([]time.Time{genNow, genNow.Add(-time.Hour), genNow.Add(48 * time.Hour), {}}).Draw(rt, label))
	case reflect.TypeFor[json.RawMessage]():
		return reflect.ValueOf(json.RawMessage(rapid.SampledFrom([]string{`{}`, `null`, `[]`, `{"k":"v"}`}).Draw(rt, label)))
	}
	switch typ.Kind() {
	case reflect.String:
		s := genString(rt, p, label)
		return reflect.ValueOf(s).Convert(typ)
	case reflect.Bool:
		return reflect.ValueOf(rapid.Bool().Draw(rt, label)).Convert(typ)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return reflect.ValueOf(rapid.Int64Range(-1, 3).Draw(rt, label)).Convert(typ)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return reflect.ValueOf(rapid.Uint64Range(0, 3).Draw(rt, label)).Convert(typ)
	case reflect.Float32, reflect.Float64:
		return reflect.ValueOf(rapid.Float64Range(-1, 3).Draw(rt, label)).Convert(typ)
	case reflect.Pointer:
		if rapid.Bool().Draw(rt, label+".nil") {
			return reflect.Zero(typ)
		}
		v := reflect.New(typ.Elem())
		v.Elem().Set(gen(rt, typ.Elem(), p, label))
		return v
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.Uint8 {
			return reflect.ValueOf(rapid.SampledFrom(p.bytes).Draw(rt, label)).Convert(typ)
		}
		n := rapid.IntRange(0, 2).Draw(rt, label+".len")
		v := reflect.MakeSlice(typ, n, n)
		for i := range n {
			v.Index(i).Set(gen(rt, typ.Elem(), p, fmt.Sprintf("%s[%d]", label, i)))
		}
		return v
	case reflect.Struct:
		v := reflect.New(typ).Elem()
		for i := range typ.NumField() {
			if f := typ.Field(i); f.IsExported() {
				v.Field(i).Set(gen(rt, f.Type, p, label+"."+f.Name))
			}
		}
		return v
	}
	return reflect.Zero(typ)
}

// digest is one hash per table over all of a workspace's rows, read as the owner (RLS doesn't apply to it).
// ignore names columns to leave out per table (the timestamps now() sets, when comparing the two schemas).
func digest(db *testkit.DB, tables []string, wsp ids.WorkspaceID, ignore map[string][]string) (string, error) {
	parts := make([]string, len(tables))
	for i, tb := range tables {
		id := pgx.Identifier{tb}.Sanitize()
		row := "x::text"
		if cols := ignore[tb]; len(cols) > 0 {
			lits := make([]string, len(cols))
			for j, c := range cols {
				lits[j] = quoteLiteral(c)
			}
			row = "(to_jsonb(x) - ARRAY[" + strings.Join(lits, ", ") + "]::text[])::text"
		}
		parts[i] = fmt.Sprintf(`SELECT %s::text || ':' || md5(coalesce(string_agg(%s, '|' ORDER BY %s), '')) FROM %s x WHERE workspace_id = $1`,
			quoteLiteral(tb), row, row, id)
	}
	rows, err := db.Admin.Query(context.Background(), strings.Join(parts, " UNION ALL ")+" ORDER BY 1", string(wsp))
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var out strings.Builder
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return "", err
		}
		out.WriteString(s + "\n")
	}
	return out.String(), rows.Err()
}

func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// ---------------------------------------------------------------------------------------------------------------
// Generic seeder
// ---------------------------------------------------------------------------------------------------------------

type workspaceSeed struct {
	wsp    ids.WorkspaceID
	marker string
}

type column struct {
	name, udt  string
	nullable   bool
	hasDefault bool
}

type fkey struct {
	cols, refCols []string
	ref           string
}

var (
	likeCheck  = regexp.MustCompile(`\(?(\w+) ~~ '([^']*)'`)
	anyCheck   = regexp.MustCompile(`\(?(\w+) = ANY \(+ARRAY\['([^']*)'`)
	eqCheck    = regexp.MustCompile(`\(?(\w+) = '([^']*)'`)
	bytesCheck = regexp.MustCompile(`octet_length\((\w+)\) = (\d+)`)
	geCheck    = regexp.MustCompile(`\(?(\w+) >= (\d+)\)`)
	hexCheck   = regexp.MustCompile(`\(?(\w+) ~ '\^\[0-9a-f\]\{(\d+)\}\$'`)
)

// unseedable lists tables the generic seeder may fail to fill, each with the reason. A table missing from both the
// seeded set and this list fails the test: an empty table weakens the isolation property without notice.
var unseedable = map[string]string{}

// seedValues are for columns whose CHECKs depend on each other; nil leaves the column empty. A connection has a broker
// group, a browser host or a browser provider, and the connector "browser" goes with the last two.
// An offer is for every shared connection or names some. A browser session belongs to an agent or a person,
// and a person session records one login source.
var seedValues = map[string]map[string]any{
	"connections":             {"browser_host_id": nil, "browser_provider_id": nil, "connector": "github"},
	"agent_offers":            {"every_shared": true},
	"browser_sessions":        {"family_id": nil, "work_session_id": nil},
	"browser_person_sessions": {"web_session": nil},
	"browser_viewers":         {"web_session": nil, "secret_hash": bytes.Repeat([]byte{1}, 32)},
}

// seedFixups fill the tables whose triggers need more than the generic seeder gives.
var seedFixups = map[string]func(ctx context.Context, db *testkit.DB, sd workspaceSeed, rowsOf map[string]map[ids.WorkspaceID]map[string]any) (map[string]any, error){
	// Only a personal connection's owner writes its policy entry, in a transaction that declares the owner as its
	// actor: the entry refers to a copy of the seeded connection, personal and owned by the seeded user.
	"connection_policies": func(ctx context.Context, db *testkit.DB, sd workspaceSeed, rowsOf map[string]map[ids.WorkspaceID]map[string]any) (map[string]any, error) {
		con, usr := rowsOf["connections"][sd.wsp], rowsOf["users"][sd.wsp]
		if con == nil || usr == nil {
			return nil, fmt.Errorf("no seeded connection or user")
		}
		tx, err := db.Admin.Begin(ctx)
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		id := ids.New(ids.PrefixConnection)
		if _, err := tx.Exec(ctx, `INSERT INTO connections
			SELECT (jsonb_populate_record(c, jsonb_build_object('id', $3::text, 'label', $3::text, 'scope', 'personal', 'owner_user_id', $4::text))).*
			FROM connections c WHERE c.workspace_id = $1 AND c.id = $2`, string(sd.wsp), con["id"], id, usr["id"]); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('kelso.actor', $1::text, true)`, usr["id"]); err != nil {
			return nil, err
		}
		var row map[string]any
		if err := tx.QueryRow(ctx, `INSERT INTO connection_policies (workspace_id, connection_id, document, updated_by)
			VALUES ($1, $2, '{"marker": "`+sd.marker+`"}', $3) RETURNING to_jsonb(connection_policies.*)`, string(sd.wsp), id, usr["id"]).Scan(&row); err != nil {
			return nil, err
		}
		return row, tx.Commit(ctx)
	},
}

// seedAll inserts one row per workspace into every table of the schema (workspaces excepted: Bootstrap made them), in
// foreign key order, and returns the tables that hold rows of every workspace afterwards. Of each table's constraints
// it meets number first (counted round) first and the others after it, in their order.
func seedAll(t *testing.T, db *testkit.DB, seeds []workspaceSeed, first int) []string {
	t.Helper()
	ctx := context.Background()
	tables, cols, fks, checks := catalog(t, db)
	for _, tb := range tables {
		checks[tb], fks[tb] = startAt(checks[tb], first), startAt(fks[tb], first)
	}
	order := topo(tables, fks)
	rowsOf := map[string]map[ids.WorkspaceID]map[string]any{}
	for _, tb := range order {
		rowsOf[tb] = map[ids.WorkspaceID]map[string]any{}
		if tb == "workspaces" {
			continue
		}
		for _, sd := range seeds {
			var row map[string]any
			var err error
			if fix := seedFixups[tb]; fix != nil {
				row, err = fix(ctx, db, sd, rowsOf)
			} else {
				row, err = seedRow(ctx, db, tb, cols[tb], fks[tb], checks[tb], sd, rowsOf)
			}
			if err != nil {
				if _, ok := unseedable[tb]; !ok {
					t.Errorf("seeder: %s can't be filled (%v); simplify its CHECK shapes or add it to unseedable with a reason", tb, err)
				}
				continue
			}
			rowsOf[tb][sd.wsp] = row
		}
	}
	var out []string
	for _, tb := range tables {
		var n int
		if err := db.Admin.QueryRow(ctx, `SELECT count(DISTINCT workspace_id) FROM `+pgx.Identifier{tb}.Sanitize()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == len(seeds) {
			out = append(out, tb)
		}
	}
	return out
}

func seedRow(ctx context.Context, db *testkit.DB, tb string, cols []column, fks []fkey, checks []string, sd workspaceSeed,
	rowsOf map[string]map[ids.WorkspaceID]map[string]any) (map[string]any, error) {
	fkVal := map[string]any{}
	for _, fk := range fks {
		ref := rowsOf[fk.ref][sd.wsp]
		for i, c := range fk.cols {
			if c == "workspace_id" {
				continue
			}
			if ref == nil {
				fkVal[c] = nil
				continue
			}
			fkVal[c] = ref[fk.refCols[i]]
		}
	}
	var lastErr error
	for attempt := range 2 {
		row := map[string]any{}
		var names []string
		var vals []any
		for _, c := range cols {
			var v any
			switch {
			case c.name == "workspace_id":
				v = string(sd.wsp)
			case hasKey(seedValues[tb], c.name):
				if v = seedValues[tb][c.name]; v == nil {
					continue
				}
			case fkVal[c.name] != nil:
				v = fkVal[c.name]
			case hasKey(fkVal, c.name):
				if !c.nullable {
					return nil, fmt.Errorf("referenced row for %s missing", c.name)
				}
				continue
			case c.hasDefault:
				continue
			case c.nullable && attempt == 1:
				continue
			default:
				var ok bool
				v, ok = value(c, checks, sd.marker)
				if !ok {
					if c.nullable {
						continue
					}
					return nil, fmt.Errorf("no value for %s (%s)", c.name, c.udt)
				}
			}
			names = append(names, pgx.Identifier{c.name}.Sanitize())
			vals = append(vals, v)
			row[c.name] = v
		}
		ph := make([]string, len(vals))
		for i := range ph {
			ph[i] = fmt.Sprintf("$%d", i+1)
		}
		q := fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s) RETURNING to_jsonb(%s.*)`, pgx.Identifier{tb}.Sanitize(),
			strings.Join(names, ", "), strings.Join(ph, ", "), pgx.Identifier{tb}.Sanitize())
		var full map[string]any
		if lastErr = db.Admin.QueryRow(ctx, q, vals...).Scan(&full); lastErr == nil {
			return full, nil
		}
	}
	return nil, lastErr
}

// startAt is s from element i (counted round) on, then the elements before it.
func startAt[T any](s []T, i int) []T {
	if len(s) == 0 {
		return s
	}
	i %= len(s)
	return slices.Concat(s[i:], s[:i])
}

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

// value makes a column value that satisfies the simple CHECK shapes of the schema (LIKE 'pfx\_%', = ANY(ARRAY[…]),
// = '…', ~ '^[0-9a-f]{n}$') and carries the workspace's marker where the type allows. One shape is looked for in all
// rules before the next: a list of allowed values says what the column may hold, while a single = '…' is often half of a
// rule about two columns ((status = 'bound') = (call_id IS NOT NULL)), whichever of them comes first.
func value(c column, checks []string, marker string) (any, bool) {
	for _, ck := range checks {
		for _, m := range hexCheck.FindAllStringSubmatch(ck, -1) {
			if n, err := strconv.Atoi(m[2]); err == nil && m[1] == c.name {
				b := make([]byte, (n+1)/2)
				_, _ = rand.Read(b)
				return hex.EncodeToString(b)[:n], true
			}
		}
	}
	for _, ck := range checks {
		for _, m := range likeCheck.FindAllStringSubmatch(ck, -1) {
			if m[1] == c.name {
				pat := strings.ReplaceAll(m[2], `\_`, "_")
				return strings.Replace(pat, "%", randomID(), 1), true
			}
		}
	}
	for _, ck := range checks {
		for _, m := range anyCheck.FindAllStringSubmatch(ck, -1) {
			if m[1] == c.name {
				return m[2], true
			}
		}
	}
	for _, ck := range checks {
		for _, m := range eqCheck.FindAllStringSubmatch(ck, -1) {
			if m[1] == c.name {
				return m[2], true
			}
		}
	}
	switch c.udt {
	case "text", "varchar", "bpchar", "citext":
		if c.name == "id" {
			return randomID(), true
		}
		return marker + "-" + c.name, true
	case "bytea":
		for _, ck := range checks {
			for _, m := range bytesCheck.FindAllStringSubmatch(ck, -1) {
				if n, err := strconv.Atoi(m[2]); err == nil && m[1] == c.name {
					b := make([]byte, n)
					copy(b, marker)
					return b, true
				}
			}
		}
		return []byte(marker), true
	case "int2", "int4", "int8", "numeric":
		// A lower bound (col >= N, which is also how BETWEEN reads back) wins over the default 1.
		for _, ck := range checks {
			for _, m := range geCheck.FindAllStringSubmatch(ck, -1) {
				if n, err := strconv.Atoi(m[2]); err == nil && m[1] == c.name && n > 1 {
					return n, true
				}
			}
		}
		return 1, true
	case "bool":
		return false, true
	case "timestamptz", "timestamp":
		return genNow.Add(time.Hour), true
	case "jsonb", "json":
		return `{"m":"` + marker + `"}`, true
	case "_text":
		return []string{marker}, true
	case "_bytea":
		return [][]byte{[]byte(marker)}, true
	}
	return nil, false
}

func randomID() string {
	b := make([]byte, 13)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func catalog(t *testing.T, db *testkit.DB) ([]string, map[string][]column, map[string][]fkey, map[string][]string) {
	t.Helper()
	ctx := context.Background()
	cols := map[string][]column{}
	rows, err := db.Admin.Query(ctx, `
		SELECT c.table_name::text, c.column_name::text, c.udt_name::text, c.is_nullable = 'YES',
		       c.column_default IS NOT NULL OR c.is_identity = 'YES' OR c.is_generated = 'ALWAYS'
		FROM information_schema.columns c JOIN information_schema.tables tb
		  ON tb.table_schema = c.table_schema AND tb.table_name = c.table_name AND tb.table_type = 'BASE TABLE'
		WHERE c.table_schema = $1 ORDER BY c.table_name, c.ordinal_position`, db.Schema)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var tb string
		var c column
		if err := rows.Scan(&tb, &c.name, &c.udt, &c.nullable, &c.hasDefault); err != nil {
			t.Fatal(err)
		}
		cols[tb] = append(cols[tb], c)
	}
	rows.Close()
	var tables []string
	for tb, cs := range cols {
		if slices.ContainsFunc(cs, func(c column) bool { return c.name == "workspace_id" }) {
			tables = append(tables, tb)
		}
	}
	slices.Sort(tables)

	fks := map[string][]fkey{}
	checks := map[string][]string{}
	rows, err = db.Admin.Query(ctx, `
		SELECT r.relname::text, k.contype::text, pg_get_constraintdef(k.oid), coalesce(f.relname::text, ''),
		       coalesce((SELECT array_agg(a.attname::text ORDER BY x.n) FROM unnest(k.conkey) WITH ORDINALITY x(c, n)
		                 JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = x.c), '{}'),
		       coalesce((SELECT array_agg(a.attname::text ORDER BY x.n) FROM unnest(k.confkey) WITH ORDINALITY x(c, n)
		                 JOIN pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = x.c), '{}')
		FROM pg_constraint k JOIN pg_class r ON r.oid = k.conrelid JOIN pg_namespace n ON n.oid = r.relnamespace
		LEFT JOIN pg_class f ON f.oid = k.confrelid
		WHERE n.nspname = $1 AND k.contype IN ('c', 'f')
		ORDER BY r.relname, k.conname`, db.Schema)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var tb, typ, def, ref string
		var c, rc []string
		if err := rows.Scan(&tb, &typ, &def, &ref, &c, &rc); err != nil {
			t.Fatal(err)
		}
		if typ == "c" {
			checks[tb] = append(checks[tb], def)
		} else {
			fks[tb] = append(fks[tb], fkey{cols: c, refCols: rc, ref: ref})
		}
	}
	rows.Close()
	return tables, cols, fks, checks
}

// topo orders tables so that referenced tables come first (self references ignored).
func topo(tables []string, fks map[string][]fkey) []string {
	var out []string
	done := map[string]bool{}
	visiting := map[string]bool{}
	var visit func(string)
	visit = func(tb string) {
		if done[tb] || visiting[tb] {
			return
		}
		visiting[tb] = true
		for _, fk := range fks[tb] {
			if fk.ref != tb {
				visit(fk.ref)
			}
		}
		visiting[tb] = false
		done[tb] = true
		out = append(out, tb)
	}
	for _, tb := range tables {
		visit(tb)
	}
	return out
}
