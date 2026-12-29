package gitlab_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
)

// A refusal the connector makes before sending anything is the kit's own invalid_input with its reason, which the
// caller sees; a *kit.Error is a service error, whose text the gateway replaces with "rejected by the service".
func TestLocalRefusalsKeepTheirReason(t *testing.T) {
	m := loadManifest(t)
	for _, tt := range []struct {
		op   kit.AnyOp
		in   string
		want string
	}{
		{gitlab.IssueList, `{"limit":5}`, "project"},
		{gitlab.MRList, `{"limit":5}`, "project"},
		{gitlab.MRList, `{"project":42,"involvement":"assignee","account":7}`, "reviewer"},
	} {
		id := tt.op.Definition().ID
		ctx := newStub(t, m, id, func(*kit.Prepared) *kit.Response { return jsonResp(200, `[]`) })
		_, err := tt.op.Invoke(ctx, json.RawMessage(tt.in))
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput || !strings.Contains(ce.Reason, tt.want) {
			t.Errorf("%s %s: %v, want the kit's invalid_input naming %q", id, tt.in, err, tt.want)
		}
		if len(ctx.sent) != 0 {
			t.Errorf("%s %s: sent %d requests", id, tt.in, len(ctx.sent))
		}
	}
	for _, k := range gitlab.Watches() {
		_, err := k.Canonicalize(nil, map[string]any{"bogus-key-from-the-caller": 1})
		if !isCallInvalid(err) || strings.Contains(err.Error(), "bogus") {
			t.Errorf("%s watch args: %v, want the kit's invalid_input, without the caller's key", k.Spec().Kind, err)
		}
	}
}

func isCallInvalid(err error) bool {
	var ce *kit.CallError
	return errors.As(err, &ce) && ce.Code == problem.InvalidInput && ce.Reason != ""
}
