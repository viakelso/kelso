package pool_test

import (
	"bytes"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/grant"
)

func TestStagingHashBindsEveryEffectBearingField(t *testing.T) {
	original := grant.StagingAction{Op: grant.OpStagingStage, Session: "cse_one", Generation: 3, Connection: "con_one", Slot: "default", Owner: "usr_one", Reconnect: "con_old", Authorization: "read", Scopes: []string{"repo"}, Issuer: "https://auth.example.test", State: canary.New("staging_state"), Code: canary.New("staging_code")}
	want, err := grant.StagingHash(original)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*grant.StagingAction){
		"op": func(a *grant.StagingAction) { a.Op = grant.OpStagingActivate }, "session": func(a *grant.StagingAction) { a.Session = "cse_other" }, "generation": func(a *grant.StagingAction) { a.Generation++ }, "connection": func(a *grant.StagingAction) { a.Connection = "con_other" }, "slot": func(a *grant.StagingAction) { a.Slot = "other" }, "owner": func(a *grant.StagingAction) { a.Owner = "usr_other" }, "reconnect": func(a *grant.StagingAction) { a.Reconnect = "con_other" }, "authorization": func(a *grant.StagingAction) { a.Authorization = "write" }, "scopes": func(a *grant.StagingAction) { a.Scopes = []string{"other"} }, "issuer": func(a *grant.StagingAction) { a.Issuer = "https://other.example.test" }, "state": func(a *grant.StagingAction) { a.State = canary.New("other_state") }, "code": func(a *grant.StagingAction) { a.Code = canary.New("other_code") },
	} {
		t.Run(name, func(t *testing.T) {
			changed := original
			change(&changed)
			got, err := grant.StagingHash(changed)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(got, want) {
				t.Fatal("changed request kept its signed digest")
			}
		})
	}
}
