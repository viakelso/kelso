package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// Pinned approvers (26 Owner-confirmed connections): the owners' passkeys whose confirmations let the gateway create
// a connection to a self-hosted host. They are pinned at join; `approvers pin --expect <digest>` replaces them with
// the gateway's current offer, fetched afresh, only when it is the set `approvers show` displayed under that digest;
// `approvers clear` removes them. All are local operator commands only.

// approverJSON is one approver as `approvers show` prints it.
type approverJSON struct {
	User        string `json:"user"`
	Name        string `json:"name,omitempty"`
	Credential  string `json:"credential"`  // base64url credential id
	Fingerprint string `json:"fingerprint"` // brokerlocal.Fingerprint of the public key
}

type approverSetJSON struct {
	RPID      string         `json:"rp_id,omitempty"`
	Origin    string         `json:"origin,omitempty"`
	Approvers []approverJSON `json:"approvers"`
	Digest    string         `json:"digest,omitempty"` // brokerlocal.ApproverSetDigest; what `approvers pin --expect` takes
}

type approversShowJSON struct {
	Pinned approverSetJSON `json:"pinned"`
	// The gateway's current offer, fetched afresh; only from a running broker connected to its gateway.
	Offer *approverSetJSON `json:"offer,omitempty"`
	// What pinning the offer would change (empty: nothing), and why there is no offer.
	Changes    []string `json:"changes,omitempty"`
	OfferError string   `json:"offer_error,omitempty"`
}

func approverSetOut(a brokerlocal.ApproverSet) approverSetJSON {
	out := approverSetJSON{RPID: a.RPID, Origin: a.Origin, Approvers: []approverJSON{}}
	for _, ap := range a.Approvers {
		out.Approvers = append(out.Approvers, approverJSON{User: ap.User, Name: ap.Name,
			Credential: base64.RawURLEncoding.EncodeToString(ap.Cred), Fingerprint: brokerlocal.Fingerprint(ap.Key)})
	}
	if len(a.Approvers) > 0 {
		out.Digest, _ = brokerlocal.ApproverSetDigest(a)
	}
	return out
}

// approverLine is one approver as a line for a person.
func approverLine(ap brokerlocal.Approver) string {
	name := ap.Name
	if name == "" {
		name = "(unnamed passkey)"
	}
	return fmt.Sprintf("%s  %-24q  key %s", ap.User, name, brokerlocal.Fingerprint(ap.Key))
}

// writeApprovers prints an approver set as lines for a person.
func writeApprovers(w io.Writer, a brokerlocal.ApproverSet) {
	for _, ap := range a.Approvers {
		_, _ = fmt.Fprintf(w, "  %s\n", approverLine(ap))
	}
	if a.Origin != "" {
		_, _ = fmt.Fprintf(w, "  for the admin at %s (passkeys of %s)\n", a.Origin, a.RPID)
	}
}

// approverChanges lists what pinning next in place of pinned changes, for a person: a change of the passkeys' site or
// the admin's origin first (it means another admin, or the same one moved), then each passkey added or removed.
func approverChanges(pinned, next brokerlocal.ApproverSet) []string {
	var out []string
	if len(pinned.Approvers) > 0 && pinned.RPID != next.RPID {
		out = append(out, fmt.Sprintf("WARNING: the passkeys' site changes from %s to %s: pin only if the admin moved there on purpose",
			pinned.RPID, next.RPID))
	}
	if len(pinned.Approvers) > 0 && pinned.Origin != next.Origin {
		out = append(out, fmt.Sprintf("WARNING: the admin's address changes from %s to %s: pin only if the admin moved there on purpose",
			pinned.Origin, next.Origin))
	}
	same := func(a, b brokerlocal.Approver) bool {
		return a.User == b.User && a.Name == b.Name && bytes.Equal(a.Cred, b.Cred) && bytes.Equal(a.Key, b.Key)
	}
	for _, ap := range pinned.Approvers {
		if !slices.ContainsFunc(next.Approvers, func(o brokerlocal.Approver) bool { return same(o, ap) }) {
			out = append(out, "- "+approverLine(ap))
		}
	}
	for _, ap := range next.Approvers {
		if !slices.ContainsFunc(pinned.Approvers, func(o brokerlocal.Approver) bool { return same(o, ap) }) {
			out = append(out, "+ "+approverLine(ap))
		}
	}
	return out
}

// freshOffer asks the gateway for its current approver set over the running broker's tunnel; the offer kept from
// the session's Welcome may predate an owner's new or removed passkey.
func (a *app) freshOffer(ctx context.Context) (brokerlocal.ApproverSet, error) {
	a.mu.Lock()
	c := a.client
	a.mu.Unlock()
	if c == nil {
		return brokerlocal.ApproverSet{}, errors.New("the broker isn't running: start it (kelso-broker run), then run this again")
	}
	if err := c.RefreshApprovers(ctx); err != nil {
		if errors.Is(err, tunnel.ErrNotConnected) {
			return brokerlocal.ApproverSet{}, errors.New("the broker isn't connected to its gateway: wait until it is (kelso-broker status)")
		}
		return brokerlocal.ApproverSet{}, err
	}
	offer, ok := a.state.ApproverOffer()
	if !ok {
		return brokerlocal.ApproverSet{}, errors.New("the gateway's owner passkeys didn't arrive")
	}
	return offer, nil
}

func approversShow(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	pins, err := a.state.Approvers()
	if err != nil {
		return nil, err
	}
	out := approversShowJSON{Pinned: approverSetOut(pins)}
	a.mu.Lock()
	running := a.client != nil
	a.mu.Unlock()
	if !running {
		return out, nil // a local command: only the running broker talks to the gateway
	}
	offer, err := a.freshOffer(ctx)
	if err != nil {
		out.OfferError = err.Error()
		return out, nil
	}
	o := approverSetOut(offer)
	out.Offer = &o
	out.Changes = approverChanges(pins, offer)
	return out, nil
}

// pinArgs are `approvers pin`'s arguments.
type pinArgs struct {
	Expect string `json:"expect,omitempty"` // the offer's digest, as `approvers show` printed it
}

// approversPin pins the gateway's current offer, fetched afresh, when its digest is the one the operator reviewed
// (pinArgs.Expect). Without it, or when the offer changed since, nothing is pinned and the changes are listed. It
// needs the running broker, which holds the gateway session; an empty offer is refused (clear is its own command).
func approversPin(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in pinArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	offer, err := a.freshOffer(ctx)
	if err != nil {
		return nil, err
	}
	if len(offer.Approvers) == 0 {
		return nil, errors.New("the gateway offers no owner passkeys (no owner has one, or confirmations use upstream sign-in); to remove the pins, run kelso-broker approvers clear")
	}
	pins, err := a.state.Approvers()
	if err != nil {
		return nil, err
	}
	digest, err := brokerlocal.ApproverSetDigest(offer)
	if err != nil {
		return nil, err
	}
	changes := approverChanges(pins, offer)
	if len(changes) > 0 && in.Expect != digest {
		var b strings.Builder
		if in.Expect == "" {
			b.WriteString("nothing pinned: review what pinning the gateway's offer changes:\n")
		} else {
			fmt.Fprintf(&b, "nothing pinned: the gateway's offer is %s, not the %s you reviewed; review it again:\n", digest, in.Expect)
		}
		for _, c := range changes {
			fmt.Fprintf(&b, "  %s\n", c)
		}
		b.WriteString("Pin only passkeys the owners know they added, for your admin's address; then run:\n")
		fmt.Fprintf(&b, "  kelso-broker approvers pin --expect %s", digest)
		return nil, errors.New(b.String())
	}
	changed, err := a.state.PinApprovers(offer)
	if err != nil {
		return nil, err
	}
	a.notify()
	var b strings.Builder
	if changed {
		b.WriteString("Pinned owner passkeys:\n")
	} else {
		b.WriteString("Already pinned:\n")
	}
	writeApprovers(&b, offer)
	return strings.TrimRight(b.String(), "\n"), nil
}

func approversClear(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	changed, err := a.state.PinApprovers(brokerlocal.ApproverSet{})
	if err != nil {
		return nil, err
	}
	a.notify()
	if !changed {
		return "no owner passkey was pinned", nil
	}
	return "owner passkeys removed: connections to self-hosted services are added on this host only (kelso-broker connection add)", nil
}
