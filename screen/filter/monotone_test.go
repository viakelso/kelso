package filter_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// A rule acting on a whole item with a less restrictive action than a span rule on the same finding still applies:
// the span rule's higher action doesn't hide the item rule (resolution per unit).
func TestWiderUnitRestrictionIsNotHiddenByAStrongerSpanAction(t *testing.T) {
	fm := monoFieldMap
	out := []byte(`{"items":[{"id":"1","from":"x@corp.example","subject":"hello","body":"write to bob@corp.example about plainword","labels":["inbox"]}]}`)
	email := &screen.DetectorMatch{Kind: screen.KindEmail}
	for _, rules := range [][]screen.DataRule{
		{{Name: "item", Match: screen.Match{Detector: email}, Action: screen.ActionWithhold, Unit: screen.UnitItem, AdminOnly: true},
			{Name: "span", Match: screen.Match{Detector: email}, Action: screen.ActionDrop, AdminOnly: true}},
		{{Name: "span", Match: screen.Match{Detector: email}, Action: screen.ActionDrop, AdminOnly: true},
			{Name: "item", Match: screen.Match{Detector: email}, Action: screen.ActionWithhold, Unit: screen.UnitItem, AdminOnly: true}},
	} {
		c := screen.Connection{ID: "c", Label: "c", Rules: rules}
		r := filter.New().Run(context.Background(), c, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, fm, out)
		if strings.Contains(string(r.Response.JSON), "plainword") {
			t.Fatalf("the item rule did not apply: %s", r.Response.JSON)
		}
		if len(r.Response.Withheld) != 1 {
			t.Fatalf("withheld %d values, want the item", len(r.Response.Withheld))
		}
	}
}

// Among equal actions and units, a kind-only marker wins whatever the rule order, so adding a rule can't make a
// marker show a partial value it hid.
func TestKindOnlyMarkerWinsTies(t *testing.T) {
	out := []byte(`{"items":[{"id":"1","body":"card 4111 1111 1111 1111 here"}]}`)
	card := &screen.DetectorMatch{Kind: screen.KindCard}
	kind := screen.DataRule{Name: "kind", Match: screen.Match{Detector: card}, Action: screen.ActionMask, Marker: "kind", AdminOnly: true}
	full := screen.DataRule{Name: "full", Match: screen.Match{Detector: card}, Action: screen.ActionMask, AdminOnly: true}
	for _, rules := range [][]screen.DataRule{{kind, full}, {full, kind}} {
		c := screen.Connection{ID: "c", Label: "c", Rules: rules}
		r := filter.New().Run(context.Background(), c, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, monoFieldMap, out)
		if strings.Contains(string(r.Response.JSON), "1111]") || !strings.Contains(string(r.Response.JSON), "[kelso:masked card]") {
			t.Fatalf("rules %s, %s: %s", rules[0].Name, rules[1].Name, r.Response.JSON)
		}
	}
}

// Inside a lock a withhold or mask rule at any unit drops the locked value: it is never withheld (an approval could
// release it) and no mask hint shows part of it.
func TestLockDropsWhatRulesWouldWithhold(t *testing.T) {
	out := []byte(`{"items":[{"id":"1","from":"x@corp.example","subject":"hi","body":"Your verification code is 482913","labels":["inbox"]}]}`)
	otp := &screen.DetectorMatch{Kind: screen.KindOTP}
	lock := []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP}}}
	for _, a := range []screen.Action{screen.ActionWithhold, screen.ActionMask} {
		for _, u := range units {
			c := screen.Connection{ID: "c", Label: "c", Locks: lock,
				Rules: []screen.DataRule{{Name: "r", Match: screen.Match{Detector: otp}, Action: a, Unit: u, AdminOnly: true}}}
			r := filter.New().Run(context.Background(), c, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, monoFieldMap, out)
			if strings.Contains(string(r.Response.JSON), "482913") || strings.Contains(string(r.Response.JSON), "2913") {
				t.Fatalf("%s/%s: the code passed: %s", a, u, r.Response.JSON)
			}
			if len(r.Response.Withheld) != 0 {
				t.Fatalf("%s/%s: a locked value was withheld", a, u)
			}
		}
	}
}

// A value, path or sender rule that withholds or masks a field, item or span holding a locked value drops it
// instead: the lock's class decides, not the rule's match.
func TestLockOverridesOtherRulesWithholding(t *testing.T) {
	out := []byte(`{"items":[{"id":"1","from":"x@corp.example","subject":"hi","body":"Your verification code is 482913","labels":["inbox"]}]}`)
	lock := []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP}}}
	for _, m := range []screen.Match{
		{Value: &screen.ValueMatch{Regex: `\d{6}`}},
		{Path: "items[*].body"},
		{Path: "items"},
		{Path: "items[*]"},
		{Path: "items[0]"},
		{From: []string{"*@corp.example"}},
	} {
		for _, a := range []screen.Action{screen.ActionWithhold, screen.ActionMask} {
			for _, u := range units {
				c := screen.Connection{ID: "c", Label: "c", Locks: lock,
					Rules: []screen.DataRule{{Name: "r", Match: m, Action: a, Unit: u, AdminOnly: true}}}
				r := filter.New().Run(context.Background(), c, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, monoFieldMap, out)
				if strings.Contains(string(r.Response.JSON), "2913") {
					t.Fatalf("%+v %s/%s: the code passed: %s", m, a, u, r.Response.JSON)
				}
				for _, w := range r.Response.Withheld {
					if strings.Contains(string(w.Value), "482913") {
						t.Fatalf("%+v %s/%s: the locked code was withheld", m, a, u)
					}
				}
			}
		}
	}
}

// A field mask on a finding shows no hint taken from the rest of the field: the card's hint would be the last digits
// of a PIN another rule dropped.
func TestFieldMaskHintDoesNotShowDroppedText(t *testing.T) {
	out := []byte(`{"items":[{"id":"1","body":"card 4111 1111 1111 1111 pin 9876"}]}`)
	pin := screen.DataRule{Name: "pin", Match: screen.Match{Value: &screen.ValueMatch{Regex: `pin \d+`}}, Action: screen.ActionDrop, Unit: screen.UnitSpan, AdminOnly: true}
	mask := screen.DataRule{Name: "card", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindCard}}, Action: screen.ActionMask, Unit: screen.UnitField, AdminOnly: true}
	c := screen.Connection{ID: "c", Label: "c", Rules: []screen.DataRule{pin, mask}}
	r := filter.New().Run(context.Background(), c, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, monoFieldMap, out)
	if strings.Contains(string(r.Response.JSON), "9876") || !strings.Contains(string(r.Response.JSON), "[kelso:masked card]") {
		t.Fatalf("%s", r.Response.JSON)
	}
}

// Property: what a lock removes on its own is never withheld, whatever the rules add (an approval could release it).
// The built-in rules are off, so the lock is what removes the codes, links and auth mail, and the property can't pass
// because a default rule dropped them first.
func TestLockNeverWithholds(t *testing.T) {
	op := screen.Op{ID: "x.message.list", PrincipalKind: "agent"}
	noDefaults := func() *filter.Filter { return &filter.Filter{Defaults: []screen.DataRule{}} }
	lock := []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}}}
	exercised := 0
	rapid.Check(t, func(t *rapid.T) {
		out := monoOutput(t)
		without := noDefaults().Run(context.Background(), screen.Connection{ID: "c", Label: "c"}, op, monoFieldMap, out)
		alone := noDefaults().Run(context.Background(), screen.Connection{ID: "c", Label: "c", Locks: lock}, op, monoFieldMap, out)
		c := screen.Connection{ID: "c", Label: "c", Rules: monoRules(t, "r"), Locks: lock}
		r := noDefaults().Run(context.Background(), c, op, monoFieldMap, out)
		for _, p := range planted {
			if !strings.Contains(string(without.Response.JSON), p) || strings.Contains(string(alone.Response.JSON), p) {
				continue // not something the lock removes
			}
			exercised++
			if strings.Contains(string(r.Response.JSON), p) {
				t.Fatalf("%q, which the lock removes, passed: %s", p, r.Response.JSON)
			}
			for _, w := range r.Response.Withheld {
				if strings.Contains(string(w.Value), p) {
					t.Fatalf("%q, which the lock removes, was withheld at %s (%s)", p, w.Path, w.Reason)
				}
			}
		}
	})
	if exercised == 0 {
		t.Fatal("no generated output had a value the lock removes: the property tested nothing")
	}
}

var monoFieldMap = screen.FieldMap{
	FreeText: []string{"items[*].subject", "items[*].body"},
	Authors:  map[string]string{"items[*].subject": "items[*].from", "items[*].body": "items[*].from"},
	PII:      map[string]string{"items[*].from": screen.KindEmail},
	Scope:    map[string]string{"labels": "labels"},
	Item:     &manifest.ItemMap{Path: "items[*]", Sender: "from", Subject: "subject", Keep: []string{"labels"}, Fields: map[string]string{"body": "body"}},
}

// planted are the values the monotonicity properties look for in the output; each is something a rule can act on.
var planted = []string{"alice@corp.example", "bob@other.example", "4111 1111 1111 1111", "+1 202 555 0143",
	"ghp_KELSOCANARY0123456789abcdef0123456789", "482913", "plainwordone", "plainwordtwo", "DE89370400440532013000",
	"pin 9876"}

// fragments are parts of planted values a marker's hint could show (last digits); a fragment counts as visible
// when it shows outside its planted value.
var fragments = map[string]string{"9876": "pin 9876"}

func monoItem(t *rapid.T, i int) map[string]any {
	words := rapid.SliceOfN(rapid.SampledFrom(append(slices.Clone(planted), "your verification code is", "hello", "reset")), 0, 6).Draw(t, "words")
	subj := rapid.SliceOfN(rapid.SampledFrom(append(slices.Clone(planted), "sign-in code", "news")), 0, 3).Draw(t, "subject")
	return map[string]any{
		"id": fmt.Sprint(i), "from": rapid.SampledFrom([]string{"alice@corp.example", "noreply@accounts.example", "bob@other.example"}).Draw(t, "from"),
		"subject": strings.Join(subj, " "), "body": strings.Join(words, " "),
		"labels": []any{rapid.SampledFrom([]string{"inbox", "work", "bank"}).Draw(t, "label")},
	}
}

func monoOutput(t *rapid.T) []byte {
	n := rapid.IntRange(1, 3).Draw(t, "items")
	items := make([]any, n)
	for i := range items {
		items[i] = monoItem(t, i)
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return b
}

var (
	restricting = []screen.Action{screen.ActionDrop, screen.ActionWithhold, screen.ActionMask}
	allActions  = []screen.Action{screen.ActionDrop, screen.ActionWithhold, screen.ActionMask, screen.ActionFlag, screen.ActionKeep}
	units       = []screen.Unit{"", screen.UnitSpan, screen.UnitField, screen.UnitItem}
)

// monoRule draws a data rule over the corpus's shapes with one of actions.
func monoRule(t *rapid.T, name string, actions []screen.Action) screen.DataRule {
	var m screen.Match
	switch rapid.IntRange(0, 6).Draw(t, name+"-kind") {
	case 0:
		m.Detector = &screen.DetectorMatch{Kind: rapid.SampledFrom([]string{screen.KindEmail, screen.KindCard, screen.KindPhone,
			screen.KindSecret, screen.KindOTP, screen.KindIBAN}).Draw(t, name+"-det")}
	case 1:
		m.Value = monoValue(t, name+"-re")
	case 2:
		m.From = []string{rapid.SampledFrom([]string{"*@corp.example", "noreply@*", "*"}).Draw(t, name+"-from")}
	case 3:
		m.Path = rapid.SampledFrom([]string{"items[*].body", "items[*].subject", "items[*].from", "items", "items[*]", "items[0]", "items[1]"}).Draw(t, name+"-path")
	case 4:
		m.Item = screen.ItemAuthMail
	case 5:
		m.Scope = map[string]string{"labels": rapid.SampledFrom([]string{"work", "bank", "*"}).Draw(t, name+"-scope")}
	default:
		m.Detector = &screen.DetectorMatch{Regex: `plainword\w+`, Name: "plain"}
	}
	if m.Value == nil && m.Item == "" && rapid.IntRange(0, 3).Draw(t, name+"-and-value") == 0 {
		m.Value = monoValue(t, name+"-value2")
	}
	if rapid.Bool().Draw(t, name+"-and-from") {
		m.From = []string{rapid.SampledFrom([]string{"*@corp.example", "*@other.example"}).Draw(t, name+"-from2")}
	}
	r := screen.DataRule{Name: name, Match: m, Action: rapid.SampledFrom(actions).Draw(t, name+"-action"),
		Unit: rapid.SampledFrom(units).Draw(t, name+"-unit"), AdminOnly: true}
	if rapid.IntRange(0, 3).Draw(t, name+"-sinks") == 0 {
		r.Sinks = []string{rapid.SampledFrom([]string{"response", "log"}).Draw(t, name+"-sink")}
	}
	if m.Item != "" && r.Unit == screen.UnitSpan {
		r.Unit = screen.UnitItem
	}
	if rapid.Bool().Draw(t, name+"-kindonly") {
		r.Marker = "kind"
	}
	return r
}

// monoValue draws a value match: a regex matches part of a field (a keep's or a span rule's case), a glob all of it.
func monoValue(t *rapid.T, label string) *screen.ValueMatch {
	if rapid.Bool().Draw(t, label+"-glob") {
		return &screen.ValueMatch{Glob: rapid.SampledFrom([]string{"*plainword*", "*corp*", "*pin *", "*"}).Draw(t, label)}
	}
	return &screen.ValueMatch{Regex: rapid.SampledFrom([]string{`plainword\w+`, `\d{6}`, `corp`, `pin \d+`, `hello`}).Draw(t, label)}
}

func monoRules(t *rapid.T, label string) []screen.DataRule {
	n := rapid.IntRange(0, 4).Draw(t, label)
	rules := make([]screen.DataRule, n)
	for i := range rules {
		rules[i] = monoRule(t, fmt.Sprintf("%s%d", label, i), allActions)
	}
	return rules
}

func monoLocks(t *rapid.T) []screen.Lock {
	if !rapid.Bool().Draw(t, "lock") {
		return nil
	}
	return []screen.Lock{{Connection: "*", Scope: map[string]string{"labels": rapid.SampledFrom([]string{"*", "bank"}).Draw(t, "lock-scope")},
		NeverPass: rapid.SliceOfNDistinct(rapid.SampledFrom([]string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}), 1, 3, rapid.ID[string]).Draw(t, "classes")}}
}

// visible lists the planted values the response shows.
func visible(c screen.Connection, out []byte) []string {
	resp, _ := visibleIn(c, out)
	return resp
}

// visibleIn lists the planted values the response and the log show.
func visibleIn(c screen.Connection, out []byte) (resp, log []string) {
	r := filter.New().Run(context.Background(), c, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, monoFieldMap, out)
	return shown(string(r.Response.JSON)), shown(string(r.Log))
}

func shown(text string) []string {
	var v []string
	for _, p := range planted {
		if strings.Contains(text, p) {
			v = append(v, p)
		}
	}
	for f, whole := range fragments {
		if strings.Contains(strings.ReplaceAll(text, whole, ""), f) {
			v = append(v, f)
		}
	}
	return v
}

// checkNarrower fails when next shows a value old hid, in the response or in the log, or when next's log shows a
// value its response hides (the log is never more revealing than the response).
func checkNarrower(t *rapid.T, old, next screen.Connection, out []byte) {
	wasResp, wasLog := visibleIn(old, out)
	resp, log := visibleIn(next, out)
	for _, p := range resp {
		if !slices.Contains(wasResp, p) {
			t.Fatalf("the narrower configuration shows %q, which the old one hid", p)
		}
	}
	for _, p := range log {
		if !slices.Contains(wasLog, p) {
			t.Fatalf("the narrower configuration logs %q, which the old one kept out of the log", p)
		}
		if !slices.Contains(resp, p) {
			t.Fatalf("the log shows %q, which the response hides", p)
		}
	}
}

// Property: adding a restricting rule (drop, withhold, mask) never shows a value the rules before hid.
func TestAddingARestrictingRuleNeverReveals(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		out := monoOutput(t)
		old := screen.Connection{ID: "c", Label: "c", Rules: monoRules(t, "r"), Locks: monoLocks(t)}
		next := old
		next.Rules = slices.Clone(old.Rules)
		at := rapid.IntRange(0, len(old.Rules)).Draw(t, "at")
		next.Rules = slices.Insert(next.Rules, at, monoRule(t, "x", restricting))
		checkNarrower(t, old, next, out)
	})
}

// Property: raising a restricting rule's action, widening its unit, hiding its marker's details, removing a keep or
// a flag, or adding a lock never shows a value the configuration before hid.
func TestNarrowingARuleNeverReveals(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		out := monoOutput(t)
		old := screen.Connection{ID: "c", Label: "c", Rules: monoRules(t, "r"), Locks: monoLocks(t)}
		if len(old.Rules) == 0 {
			old.Rules = []screen.DataRule{monoRule(t, "r", allActions)}
		}
		next := old
		next.Rules = slices.Clone(old.Rules)
		i := rapid.IntRange(0, len(next.Rules)-1).Draw(t, "i")
		r := &next.Rules[i]
		switch rapid.IntRange(0, 4).Draw(t, "change") {
		case 0: // raise the action
			if r.Action == screen.ActionKeep {
				r.Action = rapid.SampledFrom(restricting).Draw(t, "to")
				break
			}
			higher := slices.DeleteFunc(slices.Clone(restricting), func(a screen.Action) bool { return rankOf(a) < rankOf(r.Action) })
			r.Action = rapid.SampledFrom(append(higher, r.Action)).Draw(t, "to")
		case 1: // widen the unit
			r.Unit = rapid.SampledFrom(widerUnits(*r)).Draw(t, "unit")
		case 2:
			r.Marker = "kind"
		case 3: // remove a keep or flag
			if r.Action == screen.ActionKeep || r.Action == screen.ActionFlag {
				next.Rules = slices.Delete(next.Rules, i, i+1)
			}
		default:
			next.Locks = append(slices.Clone(old.Locks), screen.Lock{Connection: "*",
				NeverPass: []string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}})
		}
		checkNarrower(t, old, next, out)
	})
}

func rankOf(a screen.Action) int {
	return len(allActions) - slices.Index(allActions, a)
}

// widerUnits lists the units at least as wide as r's effective one.
func widerUnits(r screen.DataRule) []screen.Unit {
	eff := r.Unit
	if eff == "" {
		switch {
		case r.Match.Item != "":
			eff = screen.UnitItem
		case r.Match.Detector != nil:
			eff = screen.UnitSpan
		default:
			eff = screen.UnitField
		}
	}
	order := []screen.Unit{screen.UnitSpan, screen.UnitField, screen.UnitItem}
	return order[slices.Index(order, eff):]
}

// Regression (rapid seed 1808832173087952312 of TestNarrowingARuleNeverReveals): an item-unit mask of an OTP hid
// the whole message, its subject's address included; a lock on OTPs added then made the filter skip the mask
// (masks don't apply inside a lock) instead of dropping at its unit, so the subject showed. Inside a lock a wider
// mask applies as a drop.
func TestALockKeepsAWiderMasksUnitAsADrop(t *testing.T) {
	out := []byte(`{"items":[{"id":"0","from":"alice@corp.example","subject":"","body":"","labels":["inbox"]},` +
		`{"id":"1","from":"alice@corp.example","subject":"bob@other.example","body":"pin 9876","labels":["inbox"]}]}`)
	rules := []screen.DataRule{
		{Name: "r0", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindOTP}}, Action: screen.ActionMask, Unit: screen.UnitItem, AdminOnly: true},
		{Name: "r1", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindCard}}, Action: screen.ActionDrop, AdminOnly: true},
	}
	old := screen.Connection{ID: "c", Label: "c", Rules: rules}
	next := old
	next.Locks = []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}}}
	for _, c := range []screen.Connection{old, next} {
		if v := visible(c, out); slices.Contains(v, "bob@other.example") || slices.Contains(v, "pin 9876") || slices.Contains(v, "9876") {
			t.Errorf("locks %v: shows %v", c.Locks, v)
		}
	}
}

// Regression (rapid seed 16985248544282889609 of TestNarrowingARuleNeverReveals): a keep on a value from one sender
// cancels the less specific drop of that value at the field unit, but a drop on spans was applied match by match
// without looking at keeps, so it hid the value; widening the drop to its field then let the keep cancel it and the
// value showed. A keep cancels a less specific value rule at every unit.
func TestAKeepCancelsAValueRuleOnSpans(t *testing.T) {
	out := []byte(`{"items":[{"id":"0","from":"alice@corp.example","subject":"","body":"plainwordone","labels":["inbox"]}]}`)
	re := &screen.ValueMatch{Regex: `plainword\w+`}
	keep := screen.DataRule{Name: "keep", Match: screen.Match{Value: re, From: []string{"*@corp.example"}}, Action: screen.ActionKeep, AdminOnly: true}
	for _, u := range []screen.Unit{screen.UnitSpan, screen.UnitField} {
		drop := screen.DataRule{Name: "drop", Match: screen.Match{Value: re}, Action: screen.ActionDrop, Unit: u, AdminOnly: true}
		if v := visible(screen.Connection{ID: "c", Label: "c", Rules: []screen.DataRule{drop}}, out); slices.Contains(v, "plainwordone") {
			t.Errorf("%s: the drop alone showed the value", u)
		}
		if v := visible(screen.Connection{ID: "c", Label: "c", Rules: []screen.DataRule{drop, keep}}, out); !slices.Contains(v, "plainwordone") {
			t.Errorf("%s: the more specific keep did not cancel the drop", u)
		}
	}
}

// Property: widening a value rule's unit from spans never shows a value the spans hid, whatever keeps and other rules
// sit beside it. TestNarrowingARuleNeverReveals covers this too, but its generator draws the case (a value rule on
// spans, a more specific keep matching the same field, then the widening) about once in 10^5 runs: the regression
// above (seed 16985248544282889609) went unfound for long.
func TestWideningAValueRuleFromSpansNeverReveals(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		out := monoOutput(t)
		rules := monoRules(t, "r")
		for i := range rapid.IntRange(0, 2).Draw(t, "keeps") {
			k := monoRule(t, fmt.Sprintf("k%d", i), []screen.Action{screen.ActionKeep})
			if k.Match.Value == nil && k.Match.Item == "" {
				k.Match.Value = monoValue(t, fmt.Sprintf("k%d-value", i))
			}
			rules = append(rules, k)
		}
		v := screen.DataRule{Name: "v", Match: screen.Match{Value: &screen.ValueMatch{
			Regex: rapid.SampledFrom([]string{`plainword\w+`, `\d{6}`, `corp`, `pin \d+`}).Draw(t, "v-re")}},
			Action: rapid.SampledFrom(restricting).Draw(t, "v-action"), Unit: screen.UnitSpan, AdminOnly: true}
		if rapid.Bool().Draw(t, "v-from") {
			v.Match.From = []string{rapid.SampledFrom([]string{"*@corp.example", "*@other.example"}).Draw(t, "v-from2")}
		}
		at := rapid.IntRange(0, len(rules)).Draw(t, "at")
		old := screen.Connection{ID: "c", Label: "c", Rules: slices.Insert(slices.Clone(rules), at, v), Locks: monoLocks(t)}
		next := old
		next.Rules = slices.Clone(old.Rules)
		next.Rules[at].Unit = rapid.SampledFrom([]screen.Unit{screen.UnitField, screen.UnitItem}).Draw(t, "unit")
		checkNarrower(t, old, next, out)
	})
}
