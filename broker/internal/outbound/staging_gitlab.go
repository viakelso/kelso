package outbound

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

func (o *Outbound) gitLabTokenFacts(ctx context.Context, req state.ProbeRequest, bound *manifest.Bound, account string) ([]string, time.Time, error) {
	target, err := bound.URLAt(req.Slot, "", "/personal_access_tokens/self", "")
	if err != nil || !brokerlocal.InFence(req.Record.Fence[req.Slot], target) {
		return nil, time.Time{}, ErrProbe
	}
	// Ordinary pasted-token entry accepts identity with unknown rights. An optional self endpoint cannot make
	// that same token unusable on older instances or invent classic scopes for a fine-grained token.
	optional := req
	optional.StagedInput = false
	budget := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)/2)
	}
	if budget <= 0 {
		return nil, time.Time{}, nil
	}
	// Leave transport time for the unknown-rights fallback and the store's committing admission check.
	metadata, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	body, injected, err := o.probeSend(metadata, optional, http.MethodGet, target, nil, "")
	defer clearAll(injected)
	if err != nil {
		return nil, time.Time{}, nil
	}
	var facts struct {
		UserID   json.Number     `json:"user_id"`
		Scopes   *[]string       `json:"scopes"`
		Granular json.RawMessage `json:"granular_scopes"`
		Active   *bool           `json:"active"`
		Revoked  bool            `json:"revoked"`
		Expires  string          `json:"expires_at"`
	}
	if json.Unmarshal(body, &facts) != nil || facts.UserID == "" {
		return nil, time.Time{}, nil
	}
	if string(facts.UserID) != account {
		return nil, time.Time{}, &state.ProbeFailure{Code: "probe_failed", Class: "rejected", Sent: true}
	}
	var expires time.Time
	if facts.Expires != "" {
		expires, err = time.Parse(time.DateOnly, facts.Expires)
		if err != nil {
			return nil, time.Time{}, nil
		}
	}
	if facts.Revoked || facts.Active != nil && !*facts.Active || !expires.IsZero() && !expires.After(o.c.Now()) {
		return nil, time.Time{}, &state.ProbeFailure{Code: "token_rejected", Class: "rejected", Sent: true}
	}
	var granular []json.RawMessage
	unknown := len(facts.Granular) != 0 && (json.Unmarshal(facts.Granular, &granular) != nil || len(granular) != 0)
	if facts.Scopes == nil || unknown {
		return nil, expires, nil
	}
	scopes := *facts.Scopes
	if len(scopes) > 128 {
		return nil, expires, nil
	}
	for _, scope := range scopes {
		if len(scope) == 0 || len(scope) > 128 || strings.ContainsFunc(scope, func(r rune) bool { return r != '_' && (r < 'a' || r > 'z') && (r < '0' || r > '9') }) || leaks(scope, injected) {
			return nil, expires, nil
		}
	}
	if !slices.Contains(scopes, "api") && !slices.Contains(scopes, "read_api") {
		return nil, expires, &state.ProbeFailure{Code: "scopes_insufficient", Class: "rejected", Sent: true}
	}
	return slices.Clone(scopes), expires, nil
}
