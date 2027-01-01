package stagingwire_test

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/stagingwire"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

func sealedAction() *brokerv1.CredentialAction {
	return &brokerv1.CredentialAction{Op: grant.OpStagingStage, Slot: "default",
		Staging:      &brokerv1.StagingReference{Session: "cse_test", Generation: 1, Connection: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Slot: "default"},
		StagingBegin: &brokerv1.StagingBegin{Owner: "usr_test", Authorization: "bot_token"},
		StagingInput: &brokerv1.StagingInput{TryId: "first", Config: map[string]string{"host": "service.invalid"}, Number: bytes.Repeat([]byte{1}, hpke.NumberSize), Sealed: bytes.Repeat([]byte{2}, hpke.Overhead)}}
}

func TestSealedStagingDigestBindsEveryInputField(t *testing.T) {
	a := sealedAction()
	hash, err := stagingwire.Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	g := grant.Grant{Con: a.Staging.Connection, Chain: grant.Chain{Root: a.StagingBegin.Owner}, Act: grant.Action{K: grant.ActionCredential, Op: a.Op, Slot: "default", Gen: 1, StagingHash: hash}}
	if _, err := stagingwire.Match(g, a); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*brokerv1.StagingInput){
		"try":        func(i *brokerv1.StagingInput) { i.TryId = "second" },
		"config":     func(i *brokerv1.StagingInput) { i.Config["host"] = "other.invalid" },
		"number":     func(i *brokerv1.StagingInput) { i.Number[0] ^= 1 },
		"ciphertext": func(i *brokerv1.StagingInput) { i.Sealed[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := proto.Clone(a).(*brokerv1.CredentialAction)
			mutate(changed.StagingInput)
			if _, err := stagingwire.Match(g, changed); !errors.Is(err, stagingwire.ErrBindingMismatch) {
				t.Fatalf("changed input: %v", err)
			}
		})
	}
	g.Act.SH = make([]byte, 32)
	if _, err := stagingwire.Match(g, a); !errors.Is(err, stagingwire.ErrBindingMismatch) {
		t.Fatal("sealed stage accepted an OAuth state hash")
	}
}

func TestSealedStagingRefusesMixedUnknownAndMisplacedInput(t *testing.T) {
	for name, mutate := range map[string]func(*brokerv1.CredentialAction){
		"OAuth":        func(a *brokerv1.CredentialAction) { a.OauthCode, a.OauthState = "code", "state" },
		"unknown":      func(a *brokerv1.CredentialAction) { a.StagingInput.ProtoReflect().SetUnknown([]byte{0x98, 0x06, 1}) },
		"activate":     func(a *brokerv1.CredentialAction) { a.Op = grant.OpStagingActivate },
		"drop":         func(a *brokerv1.CredentialAction) { a.Op = grant.OpStagingDrop },
		"short number": func(a *brokerv1.CredentialAction) { a.StagingInput.Number = []byte{1} },
		"empty entry":  func(a *brokerv1.CredentialAction) { a.StagingInput.Sealed = nil },
		"control":      func(a *brokerv1.CredentialAction) { a.StagingInput.TryId = "try\n" },
	} {
		t.Run(name, func(t *testing.T) {
			a := sealedAction()
			mutate(a)
			if _, err := stagingwire.Fields(a); !errors.Is(err, stagingwire.ErrInvalid) {
				t.Fatalf("invalid input: %v", err)
			}
		})
	}
}

func TestSealedStagingEmptyConfigurationHashSurvivesTheWire(t *testing.T) {
	a := sealedAction()
	a.StagingInput.Config = map[string]string{}
	before, err := stagingwire.Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var decoded brokerv1.CredentialAction
	if err := proto.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	after, err := stagingwire.Hash(&decoded)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("wire normalization changed the signed binding")
	}
}
