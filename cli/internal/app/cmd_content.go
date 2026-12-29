package app

import (
	"context"
	"net/http"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/sdk/go/api"
)

// Withheld values (10 Withheld values): a call's result names what kelso withheld; `kelso content release` asks for
// one. The gateway holds the request as an approval that a person decides alone, so the command exits 5 like any held
// call, or waits for the decision with --wait and prints the released value.

func init() {
	register(&command{
		name:    "content release",
		summary: "Ask your user for a value kelso withheld; held for approval (exit 5), or --wait for the decision",
		examples: []string{
			"kelso content release w_…",
			"kelso content release w_… --wait --timeout 5m",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "withheld", Required: true}}, Flags: []argv.Flag{
			{Name: "wait", Field: "_wait", Kind: argv.Bool, Help: "wait for the decision and print the released value"},
			{Name: "timeout", Field: "_timeout", Kind: argv.String, Help: "how long --wait waits (Go duration, default 10m)"},
		}},
		run: runContentRelease,
	})
}

func runContentRelease(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	key := newIdempotencyKey()
	r, err := s.api().RequestContentReleaseWithResponse(ctx, &api.RequestContentReleaseParams{IdempotencyKey: &key},
		api.RequestContentReleaseJSONRequestBody{WithheldId: inv.str("withheld")})
	if err := check(r, err, http.StatusAccepted); err != nil {
		return err
	}
	return inv.held(ctx, r.JSON202)
}
