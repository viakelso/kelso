package items

import (
	"testing"

	"viakelso.com/kelso/screen/internal/matchgen"
)

// SignInPrompt answers as its pattern run over the whole text.
func TestSignInPromptIsThePattern(t *testing.T) {
	r := matchgen.New(7)
	matched := 0
	for range 1500 {
		s := matchgen.Mix(r, []string{"click", "use the link", "to ", "нажмите", "below to log in", "K", matchgen.Match(r, signInPrompt),
			matchgen.Match(r, signInPrompt)})
		want := signInPrompt.MatchString(s)
		if SignInPrompt(s) != want {
			t.Fatalf("%q: want %v", s, want)
		}
		if want {
			matched++
		}
	}
	if matched < 150 {
		t.Errorf("only %d texts matched", matched)
	}
}
