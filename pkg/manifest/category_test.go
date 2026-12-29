package manifest

import (
	"slices"
	"testing"
)

func TestOpCategories(t *testing.T) {
	all := []string{CategoryWrite, CategoryOutward, CategoryHighRisk}
	cases := []struct {
		kind    string
		risk    int
		effects []string
		want    []string
	}{
		{KindRead, 1, nil, []string{CategoryRead}},
		{KindRead, 1, []string{EffectDestructive}, []string{CategoryRead, CategoryHighRisk}},
		{KindRead, 4, nil, []string{CategoryRead, CategoryHighRisk}},
		{KindRead, 1, []string{"teleport"}, []string{CategoryRead, CategoryWrite, CategoryOutward, CategoryHighRisk}},
		{KindWrite, 2, nil, []string{CategoryWrite}},
		{KindWrite, 1, nil, []string{CategoryWrite}},
		{KindWrite, 2, []string{EffectOutward}, []string{CategoryWrite}},
		{KindWrite, 3, []string{EffectOutward}, []string{CategoryOutward}},
		{KindWrite, 3, nil, []string{CategoryOutward}},
		{KindWrite, 2, []string{EffectDestructive}, []string{CategoryHighRisk}},
		{KindWrite, 3, []string{EffectDestructive, EffectIrreversible}, []string{CategoryHighRisk}},
		{KindWrite, 3, []string{EffectOutward, EffectSecurity}, []string{CategoryOutward, CategoryHighRisk}},
		{KindWrite, 4, []string{EffectIrreversible, EffectOutward}, []string{CategoryOutward, CategoryHighRisk}},
		{KindWrite, 4, nil, []string{CategoryHighRisk}},
		{KindWrite, 2, []string{EffectMoney}, []string{CategoryHighRisk}},
		{KindWrite, 2, []string{EffectCost}, []string{CategoryHighRisk}},
		// Not known exactly: every write category.
		{KindWrite, 2, []string{"teleport"}, all},
		{KindWrite, 2, []string{EffectOutward, "teleport"}, all},
		{KindWrite, 2, []string{EffectOutward, EffectDestructive}, []string{CategoryHighRisk}},
		{"raw", 1, nil, all},
		{"", 2, nil, all},
		{KindWrite, 0, nil, []string{CategoryHighRisk}},
	}
	for _, c := range cases {
		if got := OpCategories(c.kind, c.risk, c.effects); !slices.Equal(got, c.want) {
			t.Errorf("%s risk %d %v: got %v want %v", c.kind, c.risk, c.effects, got, c.want)
		}
	}
}

// Every kind and risk falls in at least one known category, and nothing but a read lands in read.
func TestCategoriesNeverEmpty(t *testing.T) {
	for _, kind := range []string{KindRead, KindWrite, "x"} {
		for risk := 0; risk <= 5; risk++ {
			got := OpCategories(kind, risk, nil)
			if len(got) == 0 {
				t.Fatalf("%s %d: empty", kind, risk)
			}
			if kind != KindRead && slices.Contains(got, CategoryRead) {
				t.Fatalf("%s %d: %v", kind, risk, got)
			}
			for _, c := range got {
				if !ValidCategory(c) {
					t.Fatalf("%s %d: %q", kind, risk, c)
				}
			}
		}
	}
}
