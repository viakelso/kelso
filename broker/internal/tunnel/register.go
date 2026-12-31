package tunnel

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// MaxJoinTokenLen bounds a join token.
const MaxJoinTokenLen = 256

// ErrJoinToken: the join token is not of the form kelso_join_<id>_<secret>.
var ErrJoinToken = errors.New("tunnel: the join token is not of the form kelso_join_<id>_<secret>")

// JoinTokenID returns the id of a join token "kelso_join_<id>_<secret>" as the gateway names it ("join_<id>"),
// which the short authentication string covers.
func JoinTokenID(token string) (string, error) {
	rest, ok := strings.CutPrefix(token, "kelso_join_")
	if !ok || len(token) > MaxJoinTokenLen {
		return "", ErrJoinToken
	}
	id, secret, ok := strings.Cut(rest, "_")
	if !ok || id == "" || secret == "" || !idChars(id) {
		return "", ErrJoinToken
	}
	return "join_" + id, nil
}

func idChars(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// RevokedMessage is the gateway's Register and RenewCertificate refusal for a broker identity an admin revoked.
const RevokedMessage = "broker revoked"

// Refused reports whether the gateway answered Register with a refusal (the join token or the identity), rather
// than failing to answer.
func Refused(err error) bool {
	c := connect.CodeOf(err)
	return c == connect.CodePermissionDenied || c == connect.CodeFailedPrecondition
}

// Denied reports whether the gateway refused the join token itself (PermissionDenied, not a revocation): unknown,
// expired, used up, or bound to another identity, which the gateway does not tell apart.
func Denied(err error) bool {
	return connect.CodeOf(err) == connect.CodePermissionDenied && !Revoked(err)
}

// Revoked reports whether the gateway refused Register or RenewCertificate because an admin revoked this broker identity.
func Revoked(err error) bool {
	var ce *connect.Error
	return errors.As(err, &ce) && ce.Code() == connect.CodePermissionDenied && ce.Message() == RevokedMessage
}

// Join is one enrolment (06 Registration).
type Join struct {
	Gateway *Gateway // GID is the join token's gateway identity hash
	ID      *Identity
	Token   string
	// TrustBundleHash is the join token's trust-bundle hash; the bundle the gateway returns must match it.
	TrustBundleHash []byte
	Version         string
	HostClaims      map[string]string
	// Poll is the interval between Register calls while the broker is pending approval (default 5 s).
	Poll time.Duration
	// Pending is called once, with the gateway's (display-only) status, when the broker waits for approval.
	Pending func()
	// Pool joins a broker pool: its token, its certificate and the approval are for one (37 Broker pool).
	Pool bool
}

// Joined is the outcome of an approved registration.
type Joined struct {
	BrokerID    string
	Workspace   string
	Group       string // from the group configuration, "" if it names none
	Certificate []byte // DER
	TrustBundle []byte
	GroupConfig []byte
	// GID is the gateway identity the broker pins: the join token's, or its successor if the gateway rotated its
	// identity through a verified chain during the join.
	GID []byte
	// Approvers is the owners' passkeys the gateway sent to pin (26 Pinned approvers), nil when it sent none.
	// ApproversInvalid is set when it sent a set that doesn't validate: nothing is pinned then.
	Approvers        *brokerlocal.ApproverSet
	ApproversInvalid bool
}

// GroupConfig is the non-secret broker group configuration of RegisterResult.group_config (dCBOR).
type GroupConfig struct {
	V     uint   `cbor:"v"`
	Group string `cbor:"group,omitempty"`
}

// Run registers the broker and polls while the admin has not approved it. Every connection is checked against the
// pinned gateway identity before the join token is sent.
func (j *Join) Run(ctx context.Context) (*Joined, error) {
	if _, err := JoinTokenID(j.Token); err != nil {
		return nil, err
	}
	if len(j.TrustBundleHash) != 32 {
		return nil, errors.New("tunnel: the trust bundle hash must be 32 bytes")
	}
	csr, err := j.ID.CSR()
	if err != nil {
		return nil, err
	}
	req := &brokerv1.RegisterRequest{JoinToken: j.Token, IdentityPub: j.ID.Public(), SealingPub: j.ID.SealingPublic(),
		Csr: csr, Version: j.Version, HostClaims: j.HostClaims, SealingPubSig: j.ID.SealingSignature(), Pool: j.Pool}
	poll := j.Poll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	told := false
	for {
		res, err := j.register(ctx, req)
		if err != nil {
			return nil, err
		}
		switch res.GetStatus() {
		case brokerv1.RegisterResult_STATUS_ACTIVE:
			return j.accept(res)
		case brokerv1.RegisterResult_STATUS_PENDING:
			if !told && j.Pending != nil {
				j.Pending()
			}
			told = true
		default:
			return nil, errors.New("tunnel: the gateway answered Register without a status")
		}
		t := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func (j *Join) register(ctx context.Context, req *brokerv1.RegisterRequest) (*brokerv1.RegisterResult, error) {
	conn, err := j.Gateway.Dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	c := brokerv1connect.NewTunnelClient(conn.Client(), conn.Origin(), connect.WithGRPC())
	resp, err := c.Register(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, fmt.Errorf("tunnel: register: %w", err)
	}
	return resp.Msg, nil
}

// accept checks an ACTIVE RegisterResult: the broker id, the trust bundle against the join token's hash and pinned
// gateway identity, and the certificate against the identity key and the bundle's broker CA.
func (j *Join) accept(res *brokerv1.RegisterResult) (*Joined, error) {
	if res.GetBrokerId() != j.ID.BrokerID() {
		return nil, errors.New("tunnel: the gateway assigned a broker id not derived from this identity key")
	}
	tb, _, err := grant.DecodeTrustBundle(res.GetTrustBundle(), j.TrustBundleHash)
	if err != nil {
		return nil, fmt.Errorf("tunnel: the trust bundle does not match the join token: %w", err)
	}
	if !gatewayid.EqualGID(tb.GatewayIdentity, j.Gateway.GID) && !gatewayid.EqualGID(tb.GatewayIdentity, j.Gateway.Pinned()) {
		return nil, errors.New("tunnel: the trust bundle names another gateway identity than the join token")
	}
	if _, err := j.ID.TLSCertificate(res.GetCertificate()); err != nil {
		return nil, err
	}
	if err := checkIssuer(res.GetCertificate(), tb.BrokerCA, time.Now()); err != nil {
		return nil, err
	}
	out := &Joined{BrokerID: res.GetBrokerId(), Workspace: tb.Wsp, Certificate: res.GetCertificate(),
		TrustBundle: res.GetTrustBundle(), GroupConfig: res.GetGroupConfig(), GID: j.Gateway.Pinned()}
	if b := res.GetApprovers(); len(b) > 0 {
		if a, err := brokerlocal.DecodeApproverSet(b); err == nil {
			out.Approvers = &a
		} else {
			out.ApproversInvalid = true
		}
	}
	out.Group = ReadGroup(res.GetGroupConfig())
	return out, nil
}

// ReadGroup returns the group that a group configuration names, "" for none.
func ReadGroup(config []byte) string {
	var cfg GroupConfig
	if err := dcbor.Unmarshal(config, &cfg); err != nil || cfg.V != 1 || !strings.HasPrefix(cfg.Group, "bgr_") {
		return ""
	}
	return cfg.Group
}

// ReadTrustBundle decodes a trust bundle that came over a connection to the pinned gateway, without a hash to compare.
func ReadTrustBundle(b []byte) (grant.TrustBundle, error) {
	tb, _, err := grant.DecodeTrustBundle(b, grant.TrustBundleHash(b))
	return tb, err
}

// checkIssuer verifies the broker certificate chains to the trust bundle's broker CA.
func checkIssuer(certDER, caDER []byte, now time.Time) error {
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("tunnel: broker CA: %w", err)
	}
	c, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("tunnel: broker certificate: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("tunnel: the broker certificate is not issued by the pinned broker CA: %w", err)
	}
	return nil
}
