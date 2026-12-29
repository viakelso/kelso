package manifest

import (
	"strings"
	"testing"
)

func TestLintMessages(t *testing.T) {
	m := Manifest{ID: "x", Ops: []Op{
		{ID: "x.issue.label.add", Kind: KindWrite, Risk: 2, Effects: []string{EffectOutward}},
		{ID: "x.issue.label.remove", Kind: KindWrite, Risk: 2},
		{ID: "x.issue.delete", Kind: KindWrite, Risk: 3, Effects: []string{EffectDestructive}},
		{ID: "x.issue.search", Kind: KindRead, Risk: 1, Explicit: true},
		{ID: "x.issue.list", Kind: KindRead, Risk: 1},
	}}
	en := Messages{
		"x.issue.label.add":    {Label: "Label issues", Description: "Add or remove labels."},
		"x.issue.label.remove": {Label: "Label issues", Description: "Add or remove labels."},
		"x.issue.delete":       {Label: "Delete issues", Description: "Delete an issue."},
		"x.issue.search":       {Label: "Search issues", Description: "Search every issue."},
		"x.issue.list":         {Label: "Read issues", Description: "List issues."},
	}
	if fs := LintMessages(m, map[string]Messages{"en": en}); len(fs) != 0 {
		t.Fatalf("clean catalog: %v", fs)
	}
	codes := func(cat map[string]Messages) string {
		var out []string
		for _, f := range LintMessages(m, cat) {
			out = append(out, f.Code)
		}
		return strings.Join(out, ",")
	}
	for name, tc := range map[string]struct {
		cat  map[string]Messages
		want string
	}{
		"no english": {map[string]Messages{"de": {}}, "messages_default_locale"},
		"missing op": {map[string]Messages{"en": without(en, "x.issue.list")}, "messages_missing_op"},
		"another locale may leave an op out": {map[string]Messages{"en": en, "de": {
			"x.issue.list": {Label: "Issues lesen", Description: "Issues ansehen."}}}, ""},
		"unknown op":                   {map[string]Messages{"en": with(en, "x.issue.nope", OpMessage{"A", "B"})}, "messages_unknown_op"},
		"empty":                        {map[string]Messages{"en": with(en, "x.issue.list", OpMessage{"", "B"})}, "messages_empty"},
		"too long":                     {map[string]Messages{"en": with(en, "x.issue.list", OpMessage{strings.Repeat("a", 41), "B"})}, "messages_too_long"},
		"space":                        {map[string]Messages{"en": with(en, "x.issue.list", OpMessage{"A ", "B"})}, "messages_space"},
		"control":                      {map[string]Messages{"en": with(en, "x.issue.list", OpMessage{"A\u202eB", "B"})}, "messages_control"},
		"newline":                      {map[string]Messages{"en": with(en, "x.issue.list", OpMessage{"A", "B\nC"})}, "messages_control"},
		"risky shares a write's label": {map[string]Messages{"en": with(en, "x.issue.delete", OpMessage{"Label issues", "B"})}, "messages_shared_label,messages_shared_label"},
		"explicit shares a read's label (any case)": {map[string]Messages{"en": with(en, "x.issue.search", OpMessage{"read issues", "B"})}, "messages_shared_label"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := codes(tc.cat); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	if _, err := DecodeMessages([]byte(`{"x.issue.list": {"label": "A", "description": "B", "extra": 1}}`)); err == nil {
		t.Fatal("unknown field decoded")
	}
}

func with(m Messages, id string, msg OpMessage) Messages {
	out := Messages{}
	for k, v := range m {
		out[k] = v
	}
	out[id] = msg
	return out
}

func without(m Messages, id string) Messages {
	out := with(m, id, OpMessage{})
	delete(out, id)
	return out
}
