package tokens

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/pkg/keywrap"
)

// The copy-the-code redirect (`kelso login --admin --remote`, 05 Access levels) hands the code to a human, who
// could be talked into passing it on. So the request must also have been started, minutes ago, by the device the
// code is bound to: before it prints the link, the CLI calls StartRemoteSignIn with its own device token (DPoP-bound)
// and puts the ticket in the request. The ticket is a MAC over the device, its user, the PKCE challenge, the caller's
// address and the time; it needs no storage, and the consent page shows the address and the time.

// RemoteTicketTTL is how long a remote sign-in ticket is good for: the link the CLI prints works this long.
const RemoteTicketTTL = 10 * time.Minute

const remoteTicketLabel = "kelso remote sign-in ticket v1"

type remoteTicket struct {
	V         int    `json:"v"`
	Key       uint32 `json:"k"` // the MAC key version that made the ticket's MAC (ADR-0053)
	Device    string `json:"d"`
	User      string `json:"u"`
	Challenge string `json:"c"`
	Addr      string `json:"a,omitempty"`
	At        int64  `json:"t"`
}

// RemoteCheck is the check value the terminal and the consent page both show for a PKCE challenge: six characters
// of a hash, XXX-XXX. It lets the user see that the page belongs to the terminal in front of them.
func RemoteCheck(challenge string) string {
	sum := sha256.Sum256([]byte("kelso remote check\x00" + challenge))
	c := base32.StdEncoding.EncodeToString(sum[:5])[:6]
	return c[:3] + "-" + c[3:]
}

// StartRemoteSignIn implements core.AuthorizationServer.
func (s *Service) StartRemoteSignIn(ctx context.Context, p core.Principal, challenge, addr string) (core.RemoteSignInTicket, error) {
	c, ok := s.clients[p.ClientID]
	if p.Kind != ids.KindDevice || !p.DPoP || !ok || !c.DeviceBound {
		return core.RemoteSignInTicket{}, kelso.New(problem.InsufficientScope, "only a signed-in CLI device starts a remote sign-in")
	}
	if !validPKCE(challenge) {
		return core.RemoteSignInTicket{}, kelso.New(problem.InvalidInput, "code_challenge")
	}
	if len(addr) > 64 {
		addr = ""
	}
	now := s.now()
	k, err := s.keys.Current(ctx, p.Workspace, keywrap.PurposeMAC)
	if err != nil {
		return core.RemoteSignInTicket{}, kelso.Wrap(problem.Internal, err, "")
	}
	payload, err := json.Marshal(remoteTicket{V: 2, Key: k.Version, Device: string(p.ID), User: string(p.Root()), Challenge: challenge,
		Addr: addr, At: now.Unix()})
	if err != nil {
		return core.RemoteSignInTicket{}, kelso.Wrap(problem.Internal, err, "")
	}
	mac, _, err := s.keys.MACWith(ctx, p.Workspace, k.Version, remoteTicketLabel, payload)
	if err != nil {
		return core.RemoteSignInTicket{}, kelso.Wrap(problem.Internal, err, "")
	}
	return core.RemoteSignInTicket{Ticket: b64.EncodeToString(payload) + "." + b64.EncodeToString(mac),
		Check: RemoteCheck(challenge), ExpiresAt: now.Add(RemoteTicketTTL)}, nil
}

// remoteSignIn checks a copy-the-code request's ticket against the device the code is bound to and the user
// deciding, and returns what the consent page shows of it; nil when the ticket doesn't hold.
func (s *Service) remoteSignIn(ctx context.Context, p core.Principal, req core.AuthorizeRequest, device string) (*core.RemoteSignIn, error) {
	enc, sig, ok := strings.Cut(req.Ticket, ".")
	if !ok || len(req.Ticket) > 2048 {
		return nil, nil
	}
	payload, err1 := b64.DecodeString(enc)
	got, err2 := b64.DecodeString(sig)
	if err1 != nil || err2 != nil {
		return nil, nil
	}
	// The payload names the MAC key version; it is trusted only once that version's MAC matches. A version that no
	// longer verifies (past its overlap, or revoked) makes the ticket not hold.
	var t remoteTicket
	if json.Unmarshal(payload, &t) != nil || t.V != 2 || t.Key == 0 {
		return nil, nil
	}
	want, _, err := s.keys.MACWith(ctx, p.Workspace, t.Key, remoteTicketLabel, payload)
	if errors.Is(err, keys.ErrKeyUnusable) {
		return nil, nil
	}
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if !hmac.Equal(got, want) {
		return nil, nil
	}
	at, now := time.Unix(t.At, 0), s.now()
	if t.Device != device || t.User != string(p.ID) || t.Challenge != req.CodeChallenge ||
		now.Sub(at) > RemoteTicketTTL || at.After(now.Add(proofFutureMax)) {
		return nil, nil
	}
	return &core.RemoteSignIn{AskedFrom: t.Addr, AskedAt: at, Check: RemoteCheck(req.CodeChallenge)}, nil
}
