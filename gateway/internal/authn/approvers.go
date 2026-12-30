package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// Approvers returns the approver set brokers pin (26 Pinned approvers): the active passkeys of the workspace's active
// owners that reach the workspace (through the PasskeyDirectory: an owner's account passkeys, and idp passkeys of
// this workspace), with the instance's RP ID and the web origin their assertions carry. Public keys only. An owner
// without a passkey contributes nothing; a workspace whose owners have none gets an empty set.
func (s *Service) Approvers(ctx context.Context, wsp core.WorkspaceID) (brokerlocal.ApproverSet, error) {
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return brokerlocal.ApproverSet{}, err
	}
	var owners []string
	if err := s.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		var err error
		owners, err = q.ListOwnerUsers(ctx, string(wsp))
		return err
	}); err != nil {
		return brokerlocal.ApproverSet{}, internal("list owners", err)
	}
	set := brokerlocal.ApproverSet{V: brokerlocal.Version}
	for _, owner := range owners {
		pks, err := s.dir.forUser(ctx, wsp, core.UserID(owner))
		if kelso.CodeOf(err) == problem.NotFound {
			continue // no account, or not a member on both sides
		}
		if err != nil {
			return brokerlocal.ApproverSet{}, err
		}
		for _, d := range pks {
			name := d.row.Name
			if len(name) > brokerlocal.MaxApproverNameBytes {
				name = ""
			}
			if len(set.Approvers) == brokerlocal.MaxApprovers {
				break
			}
			set.Approvers = append(set.Approvers, brokerlocal.Approver{User: owner, Cred: bytes.Clone(d.row.CredentialID),
				Key: bytes.Clone(d.row.PublicKey), Name: name})
		}
	}
	if len(set.Approvers) > 0 {
		set.RPID, set.Origin = rp.ID, rp.Origin
	}
	if err := brokerlocal.ValidateApproverSet(set); err != nil {
		return brokerlocal.ApproverSet{}, internal("approver set", err)
	}
	return set, nil
}

// ConfirmationOptions returns the WebAuthn request options for an owner confirmation (26 Gateway and admin): the
// challenge is SHA-256("kelso-connection-v1" || statement), computed by the caller; allow lists the credentials the
// person may use (their own passkeys the broker pinned), and ttl bounds the ceremony.
func (s *Service) ConfirmationOptions(ctx context.Context, challenge []byte, allow [][]byte, ttl time.Duration) (json.RawMessage, error) {
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return nil, err
	}
	ds := make([]webauthn.Descriptor, 0, len(allow))
	for _, c := range allow {
		ds = append(ds, webauthn.Descriptor{ID: bytes.Clone(c)})
	}
	return rp.RequestOptions(challenge, ds, int(ttl/time.Millisecond))
}

var _ core.OwnerPasskeys = (*Service)(nil)
