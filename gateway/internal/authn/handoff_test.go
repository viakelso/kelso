package authn_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// A connection confirmation handed off by the CLI (28 Owner confirmations from the CLI): the CLI's principal opens
// and polls it; only a web session of the same user sees the statement and deposits an assertion, which is verified
// now, kept once, and signs the statement's own challenge.
func TestConnectionHandOff(t *testing.T) {
	w := newWorld(t)
	browser, _ := w.auth(w.mustEnrol().Cookie)
	cli := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixDevice)), Kind: ids.KindDevice,
		Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	cli.Chain.IDs = []core.PrincipalID{core.PrincipalID(w.owner), cli.ID}
	st := []byte("a statement the admin route decoded and checked")
	exp := w.clock.Now().Add(4 * time.Minute)

	// The statement is bounded, and its window too.
	for name, c := range map[string]struct {
		st  []byte
		exp time.Time
	}{
		"empty":   {nil, exp},
		"huge":    {bytes.Repeat([]byte{1}, 17<<10), exp},
		"expired": {st, w.clock.Now()},
		"long":    {st, w.clock.Now().Add(core.ConfirmationLifetime + time.Second)},
	} {
		if _, err := w.svc.OpenConnectionHandOff(w.ctx, cli, c.st, "s", c.exp); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	ho, err := w.svc.OpenConnectionHandOff(w.ctx, cli, st, "Confirm connection jira-dc (jira)", exp)
	if err != nil || ho.Status != core.HandOffPending || !ho.ExpiresAt.Equal(exp) {
		t.Fatalf("open %s %v", dump(ho), err)
	}
	id := ho.ChallengeID

	// Only the opener polls; only a web session of the same user sees the page.
	for _, p := range []core.Principal{browser, {Workspace: w.wsp, ID: cli.ID, Family: "fam_other", Chain: cli.Chain}} {
		_, err := w.svc.ConnectionHandOffStatus(w.ctx, p, id)
		code(t, err, problem.NotFound)
	}
	_, err = w.svc.ConnectionHandOff(w.ctx, cli, id)
	code(t, err, problem.NotFound)
	page, err := w.svc.ConnectionHandOff(w.ctx, browser, id)
	if err != nil || !bytes.Equal(page.Statement, st) || page.ChallengeID != id ||
		page.RequestedBy != (core.StepUpRequester{Principal: cli.ID, Kind: ids.KindDevice, Via: "cli"}) {
		t.Fatalf("page %s %v", dump(page), err)
	}
	// The options sign the statement's own challenge, not a step-up's.
	var opts struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(page.Options, &opts); err != nil || opts.Challenge != b64(brokerlocal.ConfirmationChallenge(st)) {
		t.Fatalf("options %s %v", page.Options, err)
	}
	// A step-up can't be completed with it.
	code(t, w.svc.CompleteStepUpHandOff(w.ctx, browser, core.StepUpAssertion{ChallengeID: id}, w.client), problem.NotFound)

	cred, err := w.key.Assert(page.Options)
	if err != nil {
		t.Fatal(err)
	}
	// A forged deposit is refused and leaves it pending; the CLI can't deposit.
	var forged map[string]any
	_ = json.Unmarshal(cred, &forged)
	resp := forged["response"].(map[string]any)
	sig := resp["signature"].(string)
	resp["signature"] = sig[:10] + map[bool]string{true: "B", false: "A"}[sig[10] == 'A'] + sig[11:]
	bad, _ := json.Marshal(forged)
	code(t, w.svc.CompleteConnectionHandOff(w.ctx, browser, id, bad, w.client), problem.Unauthenticated)
	code(t, w.svc.CompleteConnectionHandOff(w.ctx, cli, id, cred, w.client), problem.NotFound)
	if s, _ := w.svc.ConnectionHandOffStatus(w.ctx, cli, id); s.Status != core.HandOffPending || s.Credential != nil {
		t.Fatalf("after a forged deposit %s", dump(s))
	}
	if err := w.svc.CompleteConnectionHandOff(w.ctx, browser, id, cred, w.client); err != nil {
		t.Fatal(err)
	}
	code(t, w.svc.CompleteConnectionHandOff(w.ctx, browser, id, cred, w.client), problem.NotFound) // once
	s, err := w.svc.ConnectionHandOffStatus(w.ctx, cli, id)
	if err != nil || s.Status != core.HandOffCompleted || !bytes.Equal(s.Credential, cred) {
		t.Fatalf("status %s %v", dump(s), err)
	}

	// Expiry: the page refuses it and the poll says so.
	ho, _ = w.svc.OpenConnectionHandOff(w.ctx, cli, []byte("another statement"), "s", w.clock.Now().Add(time.Minute))
	w.clock.Advance(time.Minute)
	if s, _ := w.svc.ConnectionHandOffStatus(w.ctx, cli, ho.ChallengeID); s.Status != core.HandOffExpired {
		t.Fatalf("status %s", s.Status)
	}
	_, err = w.svc.ConnectionHandOff(w.ctx, browser, ho.ChallengeID)
	code(t, err, problem.NotFound)

	// Expired hand-offs, with their statements and assertions, are deleted like other ceremonies.
	w.clock.Advance(2*authn.CeremonyTTL + time.Second)
	if _, err := w.svc.OpenConnectionHandOff(w.ctx, cli, []byte("a third statement"), "s", w.clock.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, old := range []string{id, ho.ChallengeID} {
		_, err = w.svc.ConnectionHandOffStatus(w.ctx, cli, old)
		code(t, err, problem.NotFound)
	}
}
