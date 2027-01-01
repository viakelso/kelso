package pool_test

import (
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/stagingwire"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/grant"
)

func stagingBody() *brokerv1.CredentialAction {
	return &brokerv1.CredentialAction{Op: grant.OpStagingStage, Slot: "default", Staging: &brokerv1.StagingReference{Session: "cse_one", Generation: 3, Connection: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Slot: "default"}, StagingBegin: &brokerv1.StagingBegin{Owner: "usr_one", Reconnect: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", Authorization: "read"}, Scopes: []string{"repo"}, OauthState: canary.New("stage_state"), OauthCode: canary.New("stage_code"), OauthIss: "https://auth.example.test"}
}

// Both ends bind the complete body and reject fields of another order, including future unknown fields.
func TestStagingWireRefusesUnboundAndUnknownFields(t *testing.T) {
	a := stagingBody()
	hash, err := stagingwire.Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	sh := sha256.Sum256([]byte(a.OauthState))
	g := grant.Grant{Con: a.Staging.Connection, Chain: grant.Chain{Root: a.StagingBegin.Owner}, Act: grant.Action{K: grant.ActionCredential, Op: a.Op, Slot: a.Slot, Gen: 3, SH: sh[:], StagingHash: hash}}
	if _, err := stagingwire.Match(g, a); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*brokerv1.CredentialAction){
		"generation":              func(a *brokerv1.CredentialAction) { a.Staging.Generation++ },
		"owner":                   func(a *brokerv1.CredentialAction) { a.StagingBegin.Owner = "usr_other" },
		"scope":                   func(a *brokerv1.CredentialAction) { a.Scopes = []string{"other"} },
		"code":                    func(a *brokerv1.CredentialAction) { a.OauthCode = canary.New("other_code") },
		"state":                   func(a *brokerv1.CredentialAction) { a.OauthState = canary.New("other_state") },
		"issuer":                  func(a *brokerv1.CredentialAction) { a.OauthIss = "https://other.example.test" },
		"slot":                    func(a *brokerv1.CredentialAction) { a.Staging.Slot = "other" },
		"unknown order":           func(a *brokerv1.CredentialAction) { a.Op = "staging.unknown" },
		"outer generation":        func(a *brokerv1.CredentialAction) { a.Generation = 3 },
		"change":                  func(a *brokerv1.CredentialAction) { a.ChangeId = "change_other" },
		"variant":                 func(a *brokerv1.CredentialAction) { a.Variant = "other" },
		"missing reference":       func(a *brokerv1.CredentialAction) { a.Staging = nil },
		"missing binding":         func(a *brokerv1.CredentialAction) { a.StagingBegin = nil },
		"unknown action field":    func(a *brokerv1.CredentialAction) { a.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 1}) },
		"unknown reference field": func(a *brokerv1.CredentialAction) { a.Staging.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 1}) },
		"unknown binding field":   func(a *brokerv1.CredentialAction) { a.StagingBegin.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 1}) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := proto.Clone(a).(*brokerv1.CredentialAction)
			change(changed)
			_, err := stagingwire.Match(g, changed)
			if !errors.Is(err, stagingwire.ErrInvalid) && !errors.Is(err, stagingwire.ErrBindingMismatch) {
				t.Fatalf("changed body: %v", err)
			}
			canary.AssertAbsent(t, "wire refusal", []byte(err.Error()))
		})
	}
	for _, op := range []string{grant.OpStagingBegin, grant.OpStagingActivate, grant.OpStagingDrop} {
		changed := proto.Clone(a).(*brokerv1.CredentialAction)
		changed.Op = op
		if _, err := stagingwire.Fields(changed); !errors.Is(err, stagingwire.ErrInvalid) {
			t.Fatalf("callback on %s accepted", op)
		}
	}
}

func FuzzStagingWireRefusesUnknownBody(f *testing.F) {
	b, _ := proto.Marshal(stagingBody())
	f.Add(b)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 8192 {
			return
		}
		a := &brokerv1.CredentialAction{}
		if proto.Unmarshal(b, a) != nil {
			return
		}
		_, err := stagingwire.Fields(a)
		if err == nil {
			if _, err := stagingwire.Hash(a); err != nil {
				t.Fatal(err)
			}
		}
	})
}
