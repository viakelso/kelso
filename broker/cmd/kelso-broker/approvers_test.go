package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/passkey/passkeytest"
)

func approverSet(t *testing.T, user, name string) ([]byte, *passkeytest.Authenticator) {
	t.Helper()
	a := passkeytest.New(t, passkey.AlgES256, "kelso.example", "https://kelso.example")
	b, err := brokerlocal.MarshalApproverSet(brokerlocal.ApproverSet{V: 1, RPID: "kelso.example", Origin: "https://kelso.example",
		Approvers: []brokerlocal.Approver{{User: user, Cred: a.CredentialID(), Key: a.COSEKey(), Name: name}}})
	if err != nil {
		t.Fatal(err)
	}
	return b, a
}

func (h *host) shownApprovers() approversShowJSON {
	h.t.Helper()
	var out approversShowJSON
	if err := json.Unmarshal([]byte(h.ok("", "approvers", "show")), &out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func approverSetAt(t *testing.T, rp string, users ...string) []byte {
	t.Helper()
	set := brokerlocal.ApproverSet{V: 1, RPID: rp, Origin: "https://" + rp}
	for _, u := range users {
		a := passkeytest.New(t, passkey.AlgES256, rp, "https://"+rp)
		set.Approvers = append(set.Approvers, brokerlocal.Approver{User: u, Cred: a.CredentialID(), Key: a.COSEKey(), Name: "key of " + u})
	}
	b, err := brokerlocal.MarshalApproverSet(set)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func digestOf(t *testing.T, b []byte) string {
	t.Helper()
	set, err := brokerlocal.DecodeApproverSet(b)
	if err != nil {
		t.Fatal(err)
	}
	d, err := brokerlocal.ApproverSetDigest(set)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The join pins the owners' passkeys the gateway sends; later the local operator pins the gateway's current offer,
// fetched afresh and only under the digest they reviewed, or clears the pins (26 Pinned approvers). The offer alone
// never changes the pins.
func TestApprovers(t *testing.T) {
	h := newHost(t)
	first, a1 := approverSet(t, "usr_first", "laptop")
	h.gw.Approvers = first
	out := h.join()
	if !strings.Contains(out, "Pinned owner passkeys") || !strings.Contains(out, "usr_first") ||
		!strings.Contains(out, brokerlocal.Fingerprint(a1.COSEKey())) {
		t.Fatalf("join output:\n%s", out)
	}
	if got := h.shownApprovers(); len(got.Pinned.Approvers) != 1 || got.Pinned.Approvers[0].User != "usr_first" || got.Offer != nil ||
		got.Pinned.Digest != digestOf(t, first) {
		t.Fatalf("after join: %+v", got)
	}
	if _, errs, code := h.cmd("", "approvers", "pin"); code != 1 || !strings.Contains(errs, "running") {
		t.Fatalf("pin without a running broker: %d %s", code, errs)
	}

	// The session's Welcome offers the join's set; an owner then adds a passkey and another loses theirs. The
	// running broker fetches the current offer for show and pin, without a reconnect.
	h.gw.ApproverOffer = first
	h.run()
	second, _ := approverSet(t, "usr_second", "phone")
	h.gw.SetApproverOffer(second)
	got := h.shownApprovers()
	for deadline := time.Now().Add(10 * time.Second); got.Offer == nil && strings.Contains(got.OfferError, "isn't connected"); got = h.shownApprovers() {
		if time.Now().After(deadline) {
			t.Fatal("the broker never connected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.Offer == nil || len(got.Offer.Approvers) != 1 || got.Offer.Approvers[0].User != "usr_second" || got.Offer.Digest != digestOf(t, second) {
		t.Fatalf("the offer isn't the current one: %+v", got)
	}
	if got.Pinned.Approvers[0].User != "usr_first" || len(got.Changes) != 2 || !strings.HasPrefix(got.Changes[0], "- usr_first") ||
		!strings.HasPrefix(got.Changes[1], "+ usr_second") {
		t.Fatalf("the offer changed the pins, or the changes are wrong: %+v", got)
	}

	// Without the digest, or with another, nothing is pinned and the changes are listed.
	_, errs, code := h.cmd("", "approvers", "pin")
	if code != 1 || !strings.Contains(errs, "nothing pinned") || !strings.Contains(errs, "+ usr_second") ||
		!strings.Contains(errs, "--expect "+digestOf(t, second)) {
		t.Fatalf("pin without --expect: %d %s", code, errs)
	}
	reviewed := got.Offer.Digest
	third := approverSetAt(t, "kelso.example", "usr_second", "usr_third")
	h.gw.SetApproverOffer(third) // the offer changes between the look and the pin
	if _, errs, code := h.cmd("", "approvers", "pin", "--expect", reviewed); code != 1 || !strings.Contains(errs, "not the "+reviewed) ||
		!strings.Contains(errs, "usr_third") {
		t.Fatalf("pin of a changed offer: %d %s", code, errs)
	}
	if got := h.shownApprovers(); got.Pinned.Approvers[0].User != "usr_first" {
		t.Fatalf("a refused pin changed the pins: %+v", got)
	}
	if out := h.ok("", "approvers", "pin", "--expect", digestOf(t, third)); !strings.Contains(out, "Pinned owner passkeys") ||
		!strings.Contains(out, "usr_third") {
		t.Fatalf("pin: %s", out)
	}
	if got := h.shownApprovers(); len(got.Pinned.Approvers) != 2 || got.Pinned.Digest != digestOf(t, third) || len(got.Changes) != 0 {
		t.Fatalf("after pin: %+v", got)
	}
	if out := h.ok("", "approvers", "pin"); !strings.Contains(out, "Already pinned") {
		t.Fatalf("pin again: %s", out)
	}

	// Another site or admin address is called out.
	moved := approverSetAt(t, "admin.example", "usr_second")
	h.gw.SetApproverOffer(moved)
	if got := h.shownApprovers(); len(got.Changes) < 2 || !strings.Contains(got.Changes[0], "WARNING: the passkeys' site changes from kelso.example to admin.example") ||
		!strings.Contains(got.Changes[1], "WARNING: the admin's address changes") {
		t.Fatalf("a moved admin: %+v", got.Changes)
	}

	// No owner passkey left: pin refuses (clear is its own command).
	h.gw.SetApproverOffer(nil)
	if got := h.shownApprovers(); got.Offer == nil || len(got.Offer.Approvers) != 0 {
		t.Fatalf("an empty offer: %+v", got)
	}
	if _, errs, code := h.cmd("", "approvers", "pin"); code != 1 || !strings.Contains(errs, "no owner passkeys") {
		t.Fatalf("pin of nothing: %d %s", code, errs)
	}
	if out := h.ok("", "approvers", "clear"); !strings.Contains(out, "removed") {
		t.Fatalf("clear: %s", out)
	}
	if got := h.shownApprovers(); len(got.Pinned.Approvers) != 0 {
		t.Fatalf("after clear: %+v", got)
	}
}

// A re-join replaces the pins with the set the gateway sends, and one that sends none clears them: earlier pins
// belonged to the gateway the earlier join trusted.
func TestRejoinReplacesApprovers(t *testing.T) {
	h := newHost(t)
	first, _ := approverSet(t, "usr_first", "laptop")
	h.gw.Approvers = first
	h.join()
	h.gw.Approvers = nil
	out := h.ok("", "join", "--rejoin", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken,
		"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash))
	if !strings.Contains(out, "earlier pins are removed") {
		t.Fatalf("rejoin output:\n%s", out)
	}
	if got := h.shownApprovers(); len(got.Pinned.Approvers) != 0 {
		t.Fatalf("pins kept across a re-join: %+v", got)
	}
}
