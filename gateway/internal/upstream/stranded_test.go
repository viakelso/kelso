package upstream

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Passkeys are asked about before the transaction that removes a provider's links. Someone who linked in between was
// not asked about, so the change is refused rather than taking what may be their only way in.
func TestSomeoneLinkedMeanwhileRefusesTheChange(t *testing.T) {
	asked := unstranded{"usr_a", "usr_b"}
	if err := asked.cover([]string{"usr_b"}); err != nil {
		t.Fatalf("a link removed meanwhile: %v", err)
	}
	if err := asked.cover([]string{"usr_a", "usr_c"}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a link made meanwhile: %v", err)
	}
}
