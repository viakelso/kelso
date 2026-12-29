package admin_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/hpke"
)

func githubBody(label string) *gen.ConnectionCreate {
	return &gen.ConnectionCreate{BrokerGroup: "default", Connector: "github", Label: label}
}

// The gateway follows the management mode its broker reports (27 Broker management modes and locks): a local broker creates
// nothing from here; a confirmed one takes a create only with an owner confirmation, which the confirmation
// route now serves for a connector without config too; a remote one refuses a confirmation it doesn't need.
func TestCreateFollowsManagementMode(t *testing.T) {
	w := newConfirmWorld(t)
	creates := func() int { w.broker.mu.Lock(); defer w.broker.mu.Unlock(); return len(w.broker.creates) }

	w.broker.mgmt = tunnelhub.Management{Mode: brokerlocal.ModeLocal}
	if _, err := w.createJira(githubBody("gh")); refusal(err) != brokerlocal.CodeModeLocal ||
		!strings.Contains(err.Error(), "kelso-broker connection add") {
		t.Fatalf("create on a local broker: %v", err)
	}
	if _, err := w.admin.PrepareConnectionConfirmation(w.as(), gen.PrepareConnectionConfirmationRequestObject{
		Body: jiraBody("dc", serverHost)}); refusal(err) != brokerlocal.CodeModeLocal {
		t.Fatalf("confirmation on a local broker: %v", err)
	}
	if creates() != 0 {
		t.Fatal("a proposal reached a local broker")
	}

	w.broker.mgmt = tunnelhub.Management{Mode: brokerlocal.ModeConfirmed}
	if _, err := w.createJira(githubBody("gh")); refusal(err) != brokerlocal.CodeConfirmationRequired {
		t.Fatalf("an unconfirmed create on a confirmed broker: %v", err)
	}
	if _, err := w.createJira(jiraBody("cloud", cloudHost)); refusal(err) != brokerlocal.CodeConfirmationRequired {
		t.Fatalf("a well-known host on a confirmed broker: %v", err)
	}
	res, err := w.admin.PrepareConnectionConfirmation(w.as(), gen.PrepareConnectionConfirmationRequestObject{Body: githubBody("gh")})
	if err != nil {
		t.Fatal(err)
	}
	c := gen.ConnectionConfirmation(res.(gen.PrepareConnectionConfirmation200JSONResponse))
	st, _ := base64.RawURLEncoding.DecodeString(c.Statement)
	body := githubBody("gh")
	body.Confirmation = &gen.ConnectionConfirmationProof{Statement: c.Statement,
		Credential: credential(w.key.Assert(brokerlocal.ConfirmationChallenge(st)))}
	got, err := w.createJira(body)
	if err != nil || got.Id != c.ConnectionId {
		t.Fatalf("a confirmed create on a confirmed broker: %+v %v", got, err)
	}
	if p := w.broker.creates[len(w.broker.creates)-1]; len(p.GetStatement()) == 0 {
		t.Fatal("the confirmation didn't reach the broker")
	}

	// Back to remote: a connector without config needs no confirmation, and one is refused.
	w.broker.mgmt = tunnelhub.Management{Mode: brokerlocal.ModeRemote}
	if _, err := w.admin.PrepareConnectionConfirmation(w.as(), gen.PrepareConnectionConfirmationRequestObject{
		Body: githubBody("gh-2")}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a confirmation nobody needs: %v", err)
	}
	if _, err := w.createJira(githubBody("gh-2")); err != nil {
		t.Fatal(err)
	}
}

// A connection its broker reports fully locked shows its lock, and the gateway refuses a credential for it
// (ceiling_locked) before anything is sealed or granted; a ceiling lock shows its maximum and leaves credentials. On
// a local broker a connection without an account pin takes its first credential on the host (mode_local), and one
// with a pin is re-authorised from here. The broker's mode shows on its card and the connection.
func TestLockedConnectionRefusesCredentials(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.create("other", gen.ShortcutReadOnly, nil)
	putSlot := func(con, slot string) error {
		target, err := w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: con})
		if err != nil {
			t.Fatal(err)
		}
		sealed := base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))
		_, err = w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: con,
			Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: target.(gen.GetSealTarget200JSONResponse).Broker, Op: gen.Put,
				Slot: slot, Sealed: sealed}})
		return err
	}
	put := func(con string) error { return putSlot(con, "default") }
	get := func(con string) gen.Connection {
		res, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: con})
		if err != nil {
			t.Fatal(err)
		}
		return res.(gen.GetConnection200JSONResponse).Body
	}
	readOnly := brokerlocal.DefaultCreationCap()
	w.broker.mgmt = tunnelhub.Management{Mode: brokerlocal.ModeRemote, Locks: map[string]tunnelhub.Lock{
		c.Id: {Max: &readOnly, Full: true}}}
	held := len(w.broker.held)
	if err := put("work"); refusal(err) != brokerlocal.CodeCeilingLocked || !strings.Contains(err.Error(), "kelso-broker lock clear "+c.Id) {
		t.Fatalf("put on a locked connection: %v", err)
	}
	if _, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"}); refusal(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("OAuth on a locked connection: %v", err)
	}
	if len(w.broker.held) != held || len(w.broker.grants) != 0 {
		t.Fatal("something reached the broker")
	}
	if got := get("work"); got.Lock == nil || !got.Lock.Full || got.Lock.Max == nil || got.Lock.Max.Access != gen.CeilingAccessRead ||
		got.ManagementMode == nil || *got.ManagementMode != gen.BrokerManagementModeRemote {
		t.Fatalf("lock %+v mode %v", got.Lock, got.ManagementMode)
	}
	if got := get("other"); got.Lock != nil {
		t.Fatalf("an unlocked connection shows a lock: %+v", got.Lock)
	}
	bs, err := w.admin.ListBrokers(w.as(), gen.ListBrokersRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	items := bs.(gen.ListBrokers200JSONResponse).Items
	if len(items) != 1 || items[0].ManagementMode == nil || *items[0].ManagementMode != gen.BrokerManagementModeRemote {
		t.Fatalf("brokers %+v", items)
	}

	// A ceiling lock leaves the credential to the mode.
	w.broker.mgmt = tunnelhub.Management{Mode: brokerlocal.ModeRemote, Locks: map[string]tunnelhub.Lock{c.Id: {Max: &readOnly}}}
	if err := put("work"); err != nil {
		t.Fatalf("put under a ceiling lock: %v", err)
	}
	if got := get("work"); got.Lock == nil || got.Lock.Full || got.AccountId == nil {
		t.Fatalf("lock %+v account %v", got.Lock, got.AccountId)
	}

	// Local: "other" has no account pinned, "work" has one.
	w.broker.mgmt = tunnelhub.Management{Mode: brokerlocal.ModeLocal}
	if err := put("other"); refusal(err) != brokerlocal.CodeModeLocal || !strings.Contains(err.Error(), "credential set --connection") {
		t.Fatalf("a first credential on a local broker: %v", err)
	}
	if err := put("work"); err != nil {
		t.Fatalf("re-authorising the pinned account on a local broker: %v", err)
	}
	// The OAuth app's slot names no account the pin holds: the host sets it.
	if err := putSlot("work", "app"); refusal(err) != brokerlocal.CodeModeLocal || !strings.Contains(err.Error(), "--slot app --kind app") {
		t.Fatalf("the app slot on a local broker: %v", err)
	}
	w.broker.mgmt = tunnelhub.Management{}
	if err := put("other"); err != nil {
		t.Fatal(err)
	}
}
