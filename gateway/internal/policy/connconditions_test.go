package policy

import (
	"strings"
	"testing"
)

// A condition keeps its meaning when it moves from names to ids, or it is refused: a condition that is converted wrongly
// lets a call through, or stops stopping one, and nobody sees it.
func TestConditionByID(t *testing.T) {
	cons := []ConnectionName{{ID: conSlack, Label: "work"}, {ID: conGithub, Label: "code"}, {ID: conOther, Label: "twice"}, {ID: conGone, Label: "twice", Removed: true}}
	ids := strings.NewReplacer("SL", conSlack, "GH", conGithub)
	for when, want := range map[string]string{
		`op.kind == "read"`:                                          `op.kind == "read"`,
		`connection.id == "x"`:                                       `connection.id == "x"`,
		`connection.label == "work"`:                                 `connection.id == "SL"`,
		`'code' != connection.label`:                                 `'GH' != connection.id`,
		`connection.label in ["work", 'code']`:                       `connection.id in ["SL", 'GH']`,
		`"é" != "" && connection.label == "work" || false`:           `"é" != "" && connection.id == "SL" || false`,
		`!(connection.label == "work") && connection.env == "work"`:  `!(connection.id == "SL") && connection.env == "work"`,
		`["a"].exists(x, connection.label == "code" && x == "code")`: `["a"].exists(x, connection.id == "GH" && x == "code")`,
	} {
		got, problem := conditionByID(when, cons)
		if problem != "" || got != ids.Replace(want) {
			t.Errorf("%s: got %s %q, want %s", when, got, problem, ids.Replace(want))
		}
	}
	for _, when := range []string{
		`connection.label == "gone"`,
		`connection.label == "twice"`,
		`connection.label in ["work", "gone"]`,
		`connection.label == "wo" + "rk"`,
		`connection.label == "w\x6frk"`,
		`connection . label == "work"`,
		`connection.label.startsWith("wo")`,
		`connection.label == "work" && connection.label.startsWith("wo")`,
		`connection.label == op.id`,
		`connection["label"] == "work"`,
		`["work"].exists(l, l == connection.label)`,
		`connection == connection`,
	} {
		if got, problem := conditionByID(when, cons); problem == "" || got != "" {
			t.Errorf("%s: converted to %s", when, got)
		} else if strings.Contains(when, "label") && !strings.Contains(problem, "connection.id") {
			t.Errorf("%s: %q doesn't say what to write", when, problem)
		}
	}
}

// Whoever writes a condition by name is told what to write instead, not only that the field doesn't exist.
func TestConditionByNameIsRefusedWithTheWayOut(t *testing.T) {
	_, err := compileWhen(`connection.label == "work"`, false, false, nil)
	if err == nil || !strings.Contains(err.Error(), "compare connection.id") {
		t.Fatalf("connection.label: %v", err)
	}
	if _, err = compileWhen(`connection.colour == "label"`, false, false, nil); err == nil || strings.Contains(err.Error(), "compare connection.id") {
		t.Fatalf("another field: %v", err)
	}
}
