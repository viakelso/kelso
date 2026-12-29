package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

func TestSecretCheck(t *testing.T) {
	c := pipeline.SecretCheck{}
	for in, want := range map[string]string{
		`{"body":"kelso_rt_abc"}`:                            "input.body",
		`{"a":{"b":["ok","x kelso_pat_1 y"]}}`:               "input.a.b[1]",
		`{"kelso_join_abc_def":1}`:                           "input.<member>",
		`{"a":{"x kelso_pat_1":1}}`:                          "input.a.<member>",
		`{"body":"\u006belso_rt_abc"}`:                       "input.body",
		`{"body":"kelso_pat_abc"}`:                           "input.body",
		`{"a":"kelso_rt_","b":"kelso_rt_<id>","c":"x"}`:      "",
		`{"secret":"whsec_abc","pem":"-----BEGIN KEY-----"}`: "",
		`{"n":12}`: "",
	} {
		err := c.CheckOutbound(context.Background(), core.Descriptor{}, json.RawMessage(in))
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v", in, err)
		case want != "" && (kelso.CodeOf(err) != problem.InvalidInput ||
			err.Error() == "" || !containsPath(err, want)):
			t.Errorf("%s: %v, want a refusal at %s", in, err, want)
		}
	}
}

func containsPath(err error, path string) bool {
	var e *kelso.Error
	if !errors.As(err, &e) {
		return false
	}
	return e.Detail == path+" carries a kelso token; kelso never sends its own secrets"
}
