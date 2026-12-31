package schemas_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/schemas"
)

const someHistory = "hst_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// answers returns the validator of one kind of answer.
func answers(t *testing.T, kind string) func(body map[string]any) error {
	t.Helper()
	d, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ManagedAnswersV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("managed-answers.v1.json", d); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("managed-answers.v1.json#/$defs/" + kind)
	if err != nil {
		t.Fatal(err)
	}
	return func(body map[string]any) error {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return validate(s, string(raw))
	}
}

// but returns a copy of body with k as v, or without k when v is nil.
func but(body map[string]any, k string, v any) map[string]any {
	c := maps.Clone(body)
	if c[k] = v; v == nil {
		delete(c, k)
	}
	return c
}

// Each row of design 37's table is accepted in its form, and refused with another can_pass, without the history or the
// detail it must have, or with another code's error or status: a server that leaves one out makes a product end an access
// it shouldn't, or never end one.
func TestManagedRefusalSchema(t *testing.T) {
	raw, err := os.ReadFile("../../docs/design/37-managed-workspaces.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), "\n## Refusals\n")
	_, rest, _ = strings.Cut(rest, "\n| `code` |")
	details := map[string]string{"assertion_invalid": "exp", "workspace_suspended": "by_operator", "workspace_deleting": "by_app",
		"ceiling_denied": "ops:write", "app_limit_reached": "users"}
	history := map[string]bool{"workspace_unknown": true, "workspace_deleted": true, "user_unknown": true}
	token, request := answers(t, "token_refusal"), answers(t, "refusal")
	n := 0
	for _, l := range strings.Split(rest, "\n")[2:] {
		if !strings.HasPrefix(l, "|") {
			break
		}
		n++
		cell := strings.Split(strings.Trim(l, "|"), "|")
		for i := range cell {
			cell[i] = strings.TrimSpace(cell[i])
		}
		code := strings.Trim(cell[0], "`")
		body := map[string]any{"code": code}
		if d := details[code]; d != "" {
			body["detail"] = d
		}
		if history[code] {
			body["history"] = someHistory
		}
		switch cell[2] {
		case "yes", "while it can be restored":
			body["can_pass"] = true
		case "no":
			body["can_pass"] = false
		case "not given":
		default:
			t.Fatalf("%s: can_pass %q", code, cell[2])
		}
		check := func(form string, valid func(map[string]any) error, body map[string]any, member string, wrong any) {
			if err := valid(body); err != nil {
				t.Errorf("%s, %s: %v", code, form, err)
				return
			}
			bad := map[string]map[string]any{"another " + member: but(body, member, wrong)}
			for _, k := range []string{"detail", "history", "can_pass"} {
				if body[k] != nil {
					bad["no "+k] = but(body, k, nil)
				}
			}
			switch can, given := body["can_pass"].(bool); {
			case !given:
				bad["a can_pass"] = but(body, "can_pass", true)
			case code == "workspace_deleting":
				if err := valid(but(body, "can_pass", false)); err != nil {
					t.Errorf("%s, %s, past its grace period: %v", code, form, err)
				}
			default:
				bad["another can_pass"] = but(body, "can_pass", !can)
			}
			for what, b := range bad {
				if valid(b) == nil {
					t.Errorf("%s, %s: accepted with %s", code, form, what)
				}
			}
		}
		if cell[3] != "–" {
			name, other := strings.Trim(strings.Fields(cell[3])[1], "`"), "invalid_request"
			if name == other {
				other = "invalid_grant" // which would end the access
			}
			check("token", token, but(body, "error", name), "error", other)
		} else if token(but(body, "error", "invalid_grant")) == nil {
			t.Errorf("%s: accepted at the token endpoint", code)
		}
		problem := but(but(body, "type", "https://viakelso.com/errors/"+code), "title", "Refused")
		if cell[4] != "–" {
			status, err := strconv.Atoi(cell[4])
			if err != nil {
				t.Fatal(err)
			}
			check("request", request, but(problem, "status", status), "status", 418)
		} else if request(but(problem, "status", 403)) == nil {
			t.Errorf("%s: accepted for a request", code)
		}
	}
	if n < 10 {
		t.Fatalf("read %d refusals", n)
	}
	// A problem says null where no time is known (13 Errors); an OAuth error leaves the member out.
	stopped := map[string]any{"code": "app_stopped", "can_pass": true, "retry_after": json.RawMessage("null")}
	problem := but(but(but(stopped, "type", "https://viakelso.com/errors/app_stopped"), "title", "Refused"), "status", 403)
	if err := request(problem); err != nil {
		t.Errorf("a problem without a time to retry: %v", err)
	}
	if request(but(problem, "retry_after", -1)) == nil || token(but(stopped, "error", "unauthorized_client")) == nil {
		t.Error("a retry_after that isn't a time is accepted")
	}
	if err := token(map[string]any{"error": "use_dpop_nonce"}); err != nil {
		t.Errorf("an error without a cause: %v", err)
	}
	if token(map[string]any{"error": "invalid_grant", "can_pass": false}) == nil {
		t.Error("a can_pass without a code is accepted")
	}
	if err := token(map[string]any{"error": "invalid_grant", "code": "a_later_code"}); err != nil {
		t.Errorf("a code of a later version: %v", err)
	}
}

// The answers that say what is so carry the history they were read from; without it a restored backup looks like the truth.
func TestManagedAnswersCarryTheHistory(t *testing.T) {
	for kind, body := range map[string]map[string]any{
		"token_answer": {"access_token": "KELSOCANARY-token", "token_type": "DPoP", "expires_in": 300},
		"discovery":    {"features": []string{"managed_workspaces"}},
		"outcome_not_found": {"type": "https://viakelso.com/errors/not_found", "title": "Not found", "status": 404,
			"code": "not_found"},
	} {
		valid := answers(t, kind)
		if err := valid(but(body, "history", someHistory)); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		if valid(body) == nil {
			t.Errorf("%s: accepted without a history", kind)
		}
		if valid(but(body, "history", "2027-01-01")) == nil {
			t.Errorf("%s: accepted with a history that isn't an opaque id", kind)
		}
	}
	if err := answers(t, "discovery")(map[string]any{"features": []string{}}); err != nil {
		t.Errorf("a gateway without managed workspaces: %v", err)
	}
	body := map[string]any{"access_token": "KELSOCANARY-token", "token_type": "DPoP", "expires_in": 300, "history": someHistory}
	for _, m := range []struct {
		k string
		v any
	}{{"refresh_token", "KELSOCANARY-refresh"}, {"token_type", "Bearer"}} {
		if answers(t, "token_answer")(but(body, m.k, m.v)) == nil {
			t.Errorf("a token answer with %s %v is accepted", m.k, m.v)
		}
	}
}
