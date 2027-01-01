// Package ids defines the gateway's opaque, prefixed identifiers (05 Principals, 11 Tables). It is a leaf package
// (standard library only) so that core, store and every block can share the types without import cycles.
//
// Public contract (docs/design/36-contracts.md, How a contract may change). An id is
// "<prefix>_<26 lower-case base32 chars>" (128 random bits), except broker ids, which derive from the identity key:
// brk_<base32(SHA-256(identity pub))[:26]>.
package ids

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
)

// Prefix is an id type prefix including the underscore.
type Prefix string

// Prefixes. Principal kinds first (05 Principals), then records.
const (
	PrefixWorkspace     Prefix = "wsp_"
	PrefixUser          Prefix = "usr_"
	PrefixDevice        Prefix = "dev_"
	PrefixAgent         Prefix = "agt_"
	PrefixApp           Prefix = "app_"
	PrefixService       Prefix = "svc_"
	PrefixBroker        Prefix = "brk_"
	PrefixConnection    Prefix = "con_"
	PrefixApproval      Prefix = "apr_"
	PrefixApprovalDec   Prefix = "apd_"
	PrefixCall          Prefix = "call_"
	PrefixSession       Prefix = "ws_" // work session
	PrefixFamily        Prefix = "fam_"
	PrefixRefreshToken  Prefix = "rt_"
	PrefixPAT           Prefix = "pat_"
	PrefixRole          Prefix = "rol_"
	PrefixRoleBinding   Prefix = "rbd_"
	PrefixPasskey       Prefix = "pk_"
	PrefixWebSession    Prefix = "wss_"
	PrefixChallenge     Prefix = "wch_" // a sign-in or registration ceremony (webauthn_ceremonies)
	PrefixEnrolCode     Prefix = "enr_"
	PrefixOIDCLink      Prefix = "oid_"
	PrefixDeviceAuth    Prefix = "dva_"
	PrefixAuthCode      Prefix = "acd_"
	PrefixBrokerGroup   Prefix = "bgr_"
	PrefixJoinToken     Prefix = "join_"
	PrefixBrokerSession Prefix = "bss_"
	PrefixMember        Prefix = "cmb_"
	PrefixCredential    Prefix = "crd_"
	PrefixPolicyVersion Prefix = "pol_"
	PrefixWithheld      Prefix = "w_"
	PrefixAuditEntry    Prefix = "aud_"
	PrefixCheckpoint    Prefix = "ckp_"
	PrefixCosignature   Prefix = "cos_"
	PrefixKey           Prefix = "key_"
	PrefixEvent         Prefix = "evt_"
	PrefixChange        Prefix = "chg_" // broker change proposal id
	PrefixExec          Prefix = "exe_" // tunnel exec id

	// Events, apps and content.
	PrefixWatch          Prefix = "wat_"
	PrefixSource         Prefix = "src_"
	PrefixSubscription   Prefix = "sub_"
	PrefixItem           Prefix = "itm_" // item reference (pkg/eventref.ItemRef), derived, never random
	PrefixCursor         Prefix = "cur_" // subscription cursor: opaque and MAC-bound, not an id of this form
	PrefixFileHandle     Prefix = "fh_"  // file handle
	PrefixStage          Prefix = "stg_" // staged upload
	PrefixNotifyDest     Prefix = "nds_" // staged notification destination (ADR-0054)
	PrefixBundle         Prefix = "bdl_" // access bundle (05 Access bundles)
	PrefixConnectSession Prefix = "cse_" // accountless product sign-in (37)
	PrefixAgentOffer     Prefix = "aof_" // an agent offered to the workspace (05 Handing an agent over)
	PrefixChangeSet      Prefix = "chs_" // change set (30 Agent-driven setup)
	PrefixSetupMode      Prefix = "stm_" // setup mode (30 Agent-driven setup)

	// 29 Workspaces and teams.
	PrefixAccount          Prefix = "acc_" // an account: one person on the instance (identity side)
	PrefixInvite           Prefix = "inv_" // kelso_inv_<id>_<secret>: the invite's public id
	PrefixConfirmChallenge Prefix = "cch_" // a confirmation challenge, passkey or upstream (confirm_challenges)
	PrefixIdentityProvider Prefix = "idp_" // a workspace's upstream OpenID provider

	PrefixBrowserHost    Prefix = "brh_" // a machine that runs browsers (38)
	PrefixBrowserSession Prefix = "brs_" // one use of a browser profile (38)
	PrefixBrowserViewer  Prefix = "brv_" // one live picture and input grant (38)
	PrefixBrowserRun     Prefix = "brr_" // a browser that runs at a provider, or may (38)
)

// Typed ids for the records other packages pass around most. All are strings on the wire and in the database.
type (
	WorkspaceID   string
	UserID        string
	AgentID       string
	ConnectionID  string
	ApprovalID    string
	CallID        string
	SessionID     string
	FamilyID      string
	BrokerID      string
	BrokerGroupID string
	PasskeyID     string
	WithheldID    string
	// PrincipalID is any principal: usr_, dev_, agt_, app_, svc_ or brk_.
	PrincipalID string

	// Events, apps and content.
	WatchID        string
	SourceID       string
	SubscriptionID string
	AppID          string

	// 29 Workspaces and teams.
	AccountID          string
	InviteID           string
	ConfirmChallengeID string
	IdentityProviderID string
)

// RandomLen is the length of the random part: 26 base32 characters, 130 bits of which 128 are random.
const RandomLen = 26

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// New returns a fresh random id with the prefix.
func New(p Prefix) string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	return string(p) + strings.ToLower(enc.EncodeToString(b[:]))
}

// BrokerIDFromKey derives a broker id from its Ed25519 identity public key.
func BrokerIDFromKey(identityPub []byte) BrokerID {
	sum := sha256.Sum256(identityPub)
	return BrokerID(string(PrefixBroker) + strings.ToLower(enc.EncodeToString(sum[:]))[:RandomLen])
}

// ErrMalformed is returned for an id with the wrong prefix or shape. It never echoes the input.
var ErrMalformed = errors.New("ids: malformed id")

// Check reports whether s is a well-formed id with prefix p.
func Check(p Prefix, s string) error {
	rest, ok := strings.CutPrefix(s, string(p))
	if !ok || len(rest) != RandomLen {
		return ErrMalformed
	}
	for _, c := range rest {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return ErrMalformed
		}
	}
	return nil
}

// CheckTaintSource reports whether s has the form of something kelso_taint_from may name: an event, an item reference or
// a file handle.
func CheckTaintSource(s string) error {
	for _, p := range []Prefix{PrefixEvent, PrefixItem, PrefixFileHandle} {
		if Check(p, s) == nil {
			return nil
		}
	}
	return ErrMalformed
}

// PrincipalKind is the kind of a principal.
type PrincipalKind string

// Principal kinds (05 Principals).
const (
	KindUser    PrincipalKind = "user"
	KindDevice  PrincipalKind = "device"
	KindAgent   PrincipalKind = "agent"
	KindApp     PrincipalKind = "app"
	KindService PrincipalKind = "service"
	KindBroker  PrincipalKind = "broker"
)

// Kind returns the principal kind from the id prefix, or "" if it is not a principal id.
func (id PrincipalID) Kind() PrincipalKind {
	s := string(id)
	switch {
	case strings.HasPrefix(s, string(PrefixUser)):
		return KindUser
	case strings.HasPrefix(s, string(PrefixDevice)):
		return KindDevice
	case strings.HasPrefix(s, string(PrefixAgent)):
		return KindAgent
	case strings.HasPrefix(s, string(PrefixApp)):
		return KindApp
	case strings.HasPrefix(s, string(PrefixService)):
		return KindService
	case strings.HasPrefix(s, string(PrefixBroker)):
		return KindBroker
	}
	return ""
}
