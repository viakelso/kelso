package openapi

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/api/problem"
)

const managedDesign = "../../docs/design/37-managed-workspaces.md"

// The tag not-built and the mark x-kelso-not-built name the same operations: the generators leave the tag out, and the
// gateway answers the marked ones with not_implemented. An operation with only one of the two would be served by nobody,
// or need a handler that doesn't exist. Each managed one takes the managing app's scope alone, over a DPoP-bound token.
func TestManagedOperations(t *testing.T) {
	ops, err := Operations(Spec)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(Spec, &d); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, o := range ops {
		var op struct {
			Tags      []string              `yaml:"tags"`
			Stability string                `yaml:"x-kelso-stability"`
			Security  []map[string][]string `yaml:"security"`
		}
		node := d.Paths[o.Route][strings.ToLower(o.Method)]
		if err := node.Decode(&op); err != nil {
			t.Fatal(err)
		}
		managed := slices.Contains(op.Tags, "managed")
		if tagged := slices.Contains(op.Tags, "not-built"); tagged != o.NotBuilt {
			t.Errorf("%s: tag not-built %v, x-kelso-not-built %v", o.ID, tagged, o.NotBuilt)
		}
		if !managed {
			continue
		}
		n++
		if !slices.Equal(o.Scopes, []string{"workspaces:manage"}) || op.Stability != "alpha" || o.Workspace != WorkspaceHome ||
			len(op.Security) != 1 || op.Security[0]["dpop"] == nil {
			t.Errorf("%s: scopes %v, stability %s, workspace %s, security %v", o.ID, o.Scopes, op.Stability, o.Workspace, op.Security)
		}
	}
	if n == 0 {
		t.Fatal("no managed operation")
	}
}

// table returns the rows of the first table after heading in design 37, each cell without its surrounding spaces.
func table(t *testing.T, heading, firstColumn string) [][]string {
	t.Helper()
	raw, err := os.ReadFile(managedDesign)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "\n"+heading+"\n")
	if !ok {
		t.Fatalf("design 37 has no %q", heading)
	}
	_, rest, ok = strings.Cut(rest, "\n| "+firstColumn+" |")
	if !ok {
		t.Fatalf("%s: no table that starts with %q", heading, firstColumn)
	}
	var rows [][]string
	for _, l := range strings.Split(rest, "\n")[2:] {
		if !strings.HasPrefix(l, "|") {
			break
		}
		cells := strings.Split(strings.Trim(l, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		rows = append(rows, cells)
	}
	return rows
}

var codeWord = regexp.MustCompile("`([a-z_]+)`")

func words(cell string) []string {
	var out []string
	for _, m := range codeWord.FindAllStringSubmatch(cell, -1) {
		out = append(out, m[1])
	}
	return out
}

func schema(t *testing.T, name string, into any) {
	t.Helper()
	var d struct {
		Components struct {
			Schemas map[string]yaml.Node `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(Spec, &d); err != nil {
		t.Fatal(err)
	}
	n := d.Components.Schemas[name]
	if err := n.Decode(into); err != nil {
		t.Fatal(err)
	}
}

// The document's state machines are the tables of design 37, transition by transition: a client, the fake and the
// gateway read one or the other.
func TestManagedStateMachines(t *testing.T) {
	for name, heading := range map[string]string{"ManagedWorkspaceState": "## Lifecycle", "ConnectSessionState": "### States"} {
		var s struct {
			Enum []string            `yaml:"enum"`
			Next map[string][]string `yaml:"x-kelso-transitions"`
		}
		schema(t, name, &s)
		want := map[string][]string{}
		for _, r := range table(t, heading, "State") {
			for _, from := range words(r[0]) {
				want[from] = slices.Sorted(slices.Values(words(r[1])))
			}
		}
		if got := slices.Sorted(slices.Values(s.Enum)); !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
			t.Errorf("%s: states %v, design 37 has %v", name, got, slices.Sorted(maps.Keys(want)))
		}
		if !maps.EqualFunc(s.Next, want, func(a, b []string) bool {
			return slices.Equal(slices.Sorted(slices.Values(a)), b)
		}) {
			t.Errorf("%s: transitions %v, design 37 has %v", name, s.Next, want)
		}
	}
}

// A session's reasons are those of design 37, each in its state.
func TestConnectSessionReasons(t *testing.T) {
	want := map[string][]string{}
	for _, r := range table(t, "### The session object", "State | `reason`") {
		state := words(r[0])[0]
		want[state] = append(want[state], words(r[1])...)
	}
	for state, name := range map[string]string{"failed": "ConnectSessionFailed", "cancelled": "ConnectSessionCancelled"} {
		var s struct {
			Properties struct {
				Reason struct {
					Enum []string `yaml:"enum"`
				} `yaml:"reason"`
			} `yaml:"properties"`
		}
		schema(t, name, &s)
		got := slices.Sorted(slices.Values(s.Properties.Reason.Enum))
		if len(got) == 0 || !slices.Equal(got, slices.Sorted(slices.Values(want[state]))) {
			t.Errorf("%s: reasons %v, design 37 has %v", state, got, want[state])
		}
	}
	if len(want) != 2 {
		t.Errorf("design 37 has reasons in %v", slices.Sorted(maps.Keys(want)))
	}
}

// answerOf returns the validator of an operation's answer with this status.
func answerOf(t *testing.T, id, status string) func(body map[string]any) error {
	t.Helper()
	var doc any
	if err := yaml.Unmarshal(Spec, &doc); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	d, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	ops, err := Operations(Spec)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ops, func(o Operation) bool { return o.ID == id })
	if i < 0 {
		t.Fatalf("no operation %s", id)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("kelso:openapi", d); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("kelso:openapi#/paths/" + strings.ReplaceAll(ops[i].Route, "/", "~1") + "/" + strings.ToLower(ops[i].Method) +
		"/responses/" + status + "/content/application~1json/schema")
	if err != nil {
		t.Fatal(err)
	}
	return func(body map[string]any) error {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return s.Validate(v)
	}
}

func with(body map[string]any, more map[string]any) map[string]any {
	c := maps.Clone(body)
	maps.Copy(c, more)
	return c
}

// Each state of a session has exactly the fields design 37 gives it, in every answer that can show the state and in no
// other: above all nothing names an account before completed, because it may be a stranger's, and only the answer that
// creates a session has its link.
func TestConnectSessionForms(t *testing.T) {
	base := map[string]any{"id": "cse_" + strings.Repeat("a", 26), "user": "u_81c7", "connector": "github"}
	fields := map[string]any{
		"deadline": "2027-01-10T10:10:00Z", "url": "https://kelso.example/connect/x", "reason": "declined", "reconnected": false,
		"connection": map[string]any{"id": "con_" + strings.Repeat("b", 26), "account_id": "583231", "account_label": "octocat", "limited": false},
		// None of these is a field of any state.
		"account_id": "583231", "account_label": "octocat", "code": "KELSOCANARY-code",
	}
	form := func(state string, has ...string) map[string]any {
		b := with(base, map[string]any{"state": state})
		for _, k := range has {
			b[k] = fields[k]
		}
		return b
	}
	forms := map[string]map[string]any{
		"new": form("created", "deadline", "url"), "created": form("created", "deadline"), "started": form("started", "deadline"),
		"awaiting_completion": form("awaiting_completion", "deadline"), "completing": form("completing"),
		"completed": form("completed", "connection", "reconnected"), "failed": form("failed", "reason"), "expired": form("expired"),
		"cancelled": with(form("cancelled"), map[string]any{"reason": "by_person"}),
	}
	final := []string{"completed", "failed", "expired", "cancelled"}
	for _, a := range []struct {
		op, status string
		shows      []string
	}{
		{"createConnectSession", "201", []string{"new"}},
		{"getConnectSession", "200", append([]string{"created", "started", "awaiting_completion", "completing"}, final...)},
		{"cancelConnectSession", "200", final}, {"cancelConnectSession", "202", []string{"completing"}},
		{"completeConnectSession", "200", final}, {"completeConnectSession", "202", []string{"completing"}},
	} {
		valid := answerOf(t, a.op, a.status)
		for name, body := range forms {
			err := valid(body)
			if shows := slices.Contains(a.shows, name); shows != (err == nil) {
				t.Errorf("%s %s with a session that is %s: accepted %v, want %v (%v)", a.op, a.status, name, err == nil, shows, err)
			}
			if err != nil {
				continue
			}
			for k := range body {
				c := maps.Clone(body)
				if delete(c, k); valid(c) == nil {
					t.Errorf("%s %s, %s: accepted without %s", a.op, a.status, name, k)
				}
			}
			for k, v := range fields {
				if name == "completed" && strings.HasPrefix(k, "account_") {
					continue // the account is named there anyway
				}
				if _, has := body[k]; !has && valid(with(body, map[string]any{k: v})) == nil {
					t.Errorf("%s %s, %s: accepted with %s", a.op, a.status, name, k)
				}
			}
			if err := valid(with(body, map[string]any{"a_later_field": 1})); err != nil {
				t.Errorf("%s %s, %s: a field of a later version is refused: %v", a.op, a.status, name, err)
			}
		}
	}
	// A reason belongs to one of the two states.
	if get := answerOf(t, "getConnectSession", "200"); get(with(forms["failed"], map[string]any{"reason": "by_app"})) == nil ||
		get(with(forms["cancelled"], map[string]any{"reason": "declined"})) == nil {
		t.Error("a session gives a reason of another state")
	}
}

// backup_days is a number of days wherever a credential is said to be destroyed: a product tells its customers how long a
// copy may remain, and would silently stop doing so if the field went.
func TestBackupDaysStayInTheContract(t *testing.T) {
	at := "2027-01-10T10:10:00Z"
	for op, body := range map[string]map[string]any{
		"deleteManagedConnection": {"id": "con_" + strings.Repeat("b", 26), "user": "u_81c7", "connector": "github", "state": "destroyed",
			"account_id": "583231", "account_label": "octocat", "limited": false, "created_at": at, "destroyed_at": at},
		"getManagedWorkspace": {"id": "wsp_" + strings.Repeat("a", 26), "external_id": "customer-7", "state": "deleting",
			"policy":     map[string]any{"read": "allow", "write": "allow", "outward": "ask", "high_risk": "ask"},
			"created_at": at, "credentials_destroyed_at": at, "history": "hst_" + strings.Repeat("a", 26)},
	} {
		valid := answerOf(t, op, "200")
		for _, ok := range []map[string]any{body, with(body, map[string]any{"backup_days": 0}), with(body, map[string]any{"backup_days": 30})} {
			if err := valid(ok); err != nil {
				t.Errorf("%s: %v", op, err)
			}
		}
		// A field the schema doesn't have would take any value.
		for _, v := range []any{-1, "30"} {
			if valid(with(body, map[string]any{"backup_days": v})) == nil {
				t.Errorf("%s: backup_days %v is accepted", op, v)
			}
		}
	}
}

// Every refusal of design 37 is a registered code with the status its table gives for a request, or for the token
// endpoint when it only occurs there.
func TestManagedRefusalsAreRegistered(t *testing.T) {
	rows := table(t, "## Refusals", "`code`")
	if len(rows) < 10 {
		t.Fatalf("read %d refusals", len(rows))
	}
	for _, r := range rows {
		code := problem.Code(words(r[0])[0])
		info, ok := problem.Lookup(code)
		status := r[4]
		if status == "–" {
			status = strings.Fields(r[3])[0]
		}
		if want, err := strconv.Atoi(status); !ok || err != nil || info.Status != want {
			t.Errorf("%s: registered %v with status %d, design 37 says %s", code, ok, info.Status, status)
		}
	}
	if info, ok := problem.Lookup(problem.ConnectCodeInvalid); !ok || info.Status != http.StatusForbidden {
		t.Errorf("connect_code_invalid: %v %+v", ok, info)
	}
}
