// Package keywrap defines the KeyWrapper interface, the only code that touches key material
// (11 KeyWrapper interface, ADR-0012). Backends live in subpackages: localfile, later pkcs11,
// transit and cloud KMS adapters.
//
// This file is a public contract (docs/design/36-contracts.md, How a contract may change). ADR-0047 split
// its signing half out as Signer, with the same methods, so every existing KeyWrapper is a Signer.
package keywrap

import (
	"context"
	"crypto"
	"errors"
	"time"
)

// WorkspaceID is a workspace's id ("wsp_" plus 26 base32 characters). The broker uses its own workspace id for its
// store KEK. AADs and key lookups bind it.
type WorkspaceID string

// WorkspaceDeployment is the reserved workspace id for keys that belong to the deployment rather than to a
// workspace: the gateway identity key (PurposeGatewayIdentity, ADR-0025), the root key, and PurposeBrokerIdentity. No real workspace id can take this value
// (ids are "wsp_" plus 26 base32 characters).
const WorkspaceDeployment WorkspaceID = "wsp_deployment"

// Purpose names a key's use. One key (and key version history) exists per workspace and purpose.
type Purpose string

// Key purposes (11 Tables, workspace_keys.purpose; 11 Key hierarchy).
const (
	PurposeData       Purpose = "data"       // KEK wrapping DEKs for gateway-held secrets
	PurposeTokenSign  Purpose = "token-sign" // access-token signing (Ed25519 or ES256)
	PurposeGrantSign  Purpose = "grant-sign" // grant and keyset signing (Ed25519)
	PurposeLogSign    Purpose = "log-sign"   // audit checkpoint signing (Ed25519)
	PurposeMAC        Purpose = "mac"        // HMAC-SHA-256: pseudonym lookup, cursor sealing, step-up challenges
	PurposeCredential Purpose = "credential" // broker store KEK (broker-side KeyWrapper only)
	// PurposeBrokerIdentity is the KEK that wraps the private keys of a broker, and of each store of a pool, while a key
	// service seals the keyring (ADR-0069). It is held under WorkspaceDeployment, by the broker-side KeyWrapper only.
	PurposeBrokerIdentity Purpose = "broker-identity"
	// 23 The queue: PurposeEventQueue is the KEK wrapping each subscription's data key (event_queue.body_enc);
	// PurposeEventCursor is the HMAC-SHA-256 key that binds subscription cursors (cur_…) to their subscription.
	PurposeEventQueue  Purpose = "event-queue"
	PurposeEventCursor Purpose = "event-cursor"
	// 25 Handles: PurposeFileHandle is the KEK wrapping the data key of a file handle's sealed op input
	// (file_handles.input_sealed).
	PurposeFileHandle Purpose = "file-handle"
	// PurposeUpstreamClient is a workspace's private_key_jwt client key
	// (Ed25519 or ES256) for its upstream OpenID provider (ADR-0026). A signing purpose that the
	// gateway's key manager doesn't handle yet.
	PurposeUpstreamClient Purpose = "upstream-client"
	// PurposeGatewayIdentity is the gateway deployment's long-lived identity key (Ed25519), held under
	// WorkspaceDeployment. It signs only TLS bindings and identity rotation statements (pkg/gatewayid, ADR-0025).
	//
	// Lifecycle rules (every CLI and broker pins this key, so a silent change locks them all out):
	//   - Create it once: use Current, and Rotate only when no version exists yet. Never include this purpose in a
	//     generic "rotate all keys" job, and never re-run creation on init.
	//   - The only rotation is an explicit operator command (kelso-gateway identity rotate) that signs the rotation
	//     statement with the current version (gatewayid.SignRotation) and publishes it in identity_chain before the
	//     new version becomes current.
	//   - Never Disable or ScheduleDestroy it, and never let a workspace-scoped path (crypto-shredding of a workspace)
	//     reach WorkspaceDeployment.
	//   - A database-backed KeyWrapper needs schema support first: workspace_keys references workspaces and checks purpose
	//     against a fixed list, so either a workspaces row for WorkspaceDeployment or a separate table, plus this purpose.
	PurposeGatewayIdentity Purpose = "gateway-identity"
	// PurposeRoot is the deployment's root wrapping key (AES-256-GCM), held under WorkspaceDeployment by a backend
	// that keeps it (the keyring file, a cloud KMS, Vault transit). It wraps only the workspaces' own keys, which the
	// gateway keeps wrapped in its database (keywrap/envelope, ADR-0046); never DEKs or data directly. Never Disable
	// it: every workspace's keys depend on it.
	PurposeRoot Purpose = "root"
)

// KeyRef identifies one version of a key in a backend. It is stored next to wrapped DEKs (key_ref).
type KeyRef struct {
	Backend   string      `json:"backend"` // "localfile", "pkcs11", "transit", "awskms", …
	Workspace WorkspaceID `json:"workspace"`
	Purpose   Purpose     `json:"purpose"`
	KeyID     string      `json:"key_id"`
	Version   uint32      `json:"version"`
}

// WrappedKey is a DEK encrypted under a KEK version.
type WrappedKey struct {
	Ref        KeyRef `json:"ref"`
	Ciphertext []byte `json:"ciphertext"`
}

// Errors every backend returns (wrapped with %w where useful). Error strings never contain key material.
var (
	ErrNotFound    = errors.New("keywrap: key not found")
	ErrDisabled    = errors.New("keywrap: key disabled")
	ErrUnwrap      = errors.New("keywrap: unwrap failed") // wrong key, wrong AAD or tampered ciphertext
	ErrUnsupported = errors.New("keywrap: operation not supported by this key or backend")
)

// Signer signs by key reference (ADR-0047). It is the part of a key backend that signing needs, so the signing
// purposes (PurposeTokenSign, PurposeGrantSign, PurposeLogSign, PurposeGatewayIdentity) can live in a backend of their
// own: a KMS, an HSM or Vault/OpenBao transit that signs without ever releasing the private key. No method returns
// private key bytes; a backend that holds none (a KMS) satisfies it as well as one that does (the keyring file and
// the envelope, which keep the key in this process's memory while it signs).
//
// Implementations: every KeyWrapper (the file default), and keywrap/signer.Remote over a non-exporting service.
// keywrap/signer/signertest is the conformance suite.
type Signer interface {
	// Sign signs a message with an asymmetric key (token, grant, log keys). It takes the message, not a digest:
	// pure Ed25519 hashes internally, and Ed25519ph signatures would not verify as COSE -19 or as C2SP signed notes.
	Sign(ctx context.Context, ref KeyRef, message []byte) ([]byte, error)
	// Public returns the public key for ref (for JWKS, keysets, log verifiers).
	Public(ctx context.Context, ref KeyRef) (crypto.PublicKey, error)
	// Current returns the active key for a workspace and purpose; Rotate creates a new version.
	Current(ctx context.Context, workspace WorkspaceID, purpose Purpose) (KeyRef, error)
	Rotate(ctx context.Context, workspace WorkspaceID, purpose Purpose) (KeyRef, error)
	// Disable makes a workspace's keys unusable at once (crypto-shredding).
	Disable(ctx context.Context, workspace WorkspaceID) error
	// ScheduleDestroy schedules irreversible deletion of a workspace's keys after the backend's waiting period
	// (KMS: 7–30 days); local backends delete at once.
	ScheduleDestroy(ctx context.Context, workspace WorkspaceID, after time.Duration) error
}

// Signing reports whether keys of a purpose are asymmetric signing keys (Signer.Sign and Signer.Public).
func Signing(p Purpose) bool {
	switch p {
	case PurposeTokenSign, PurposeGrantSign, PurposeLogSign, PurposeGatewayIdentity, PurposeUpstreamClient:
		return true
	}
	return false
}

// VersionDestroyer is a KeyWrapper that can destroy single versions of a key at once. A broker pool's store needs it to
// destroy one credential (37 Destroying a credential). A backend that only schedules a deletion doesn't implement it.
type VersionDestroyer interface {
	// DestroyOthers destroys every version of keep's key but keep, irreversibly. When it returns nil, none of them can be
	// used again through the backend, and it keeps none in a file or record of its own. That is no promise about memory,
	// old blocks or snapshots of a disk, or copies the operator made. With nothing to destroy it returns nil. It destroys nothing when it doesn't hold keep (ErrNotFound).
	DestroyOthers(ctx context.Context, keep KeyRef) error
	// Versions returns every version the backend has of the key, oldest first. Rotate makes the one after the newest, and 1
	// where there is none.
	Versions(workspace WorkspaceID, purpose Purpose) []KeyRef
}

// KeyWrapper is the only code that touches key material. No method returns raw key bytes. Implementations:
// localfile, pkcs11, transit (OpenBao/Vault), and cloud KMS adapters (AWS, GCP, Azure), all open. Its signing half
// is Signer, which a separate signing backend can serve (ADR-0047).
type KeyWrapper interface {
	Signer
	// Wrap encrypts a DEK under the key identified by ref, binding aad.
	Wrap(ctx context.Context, ref KeyRef, dek []byte, aad []byte) (WrappedKey, error)
	// Unwrap reverses Wrap. Fails if aad differs.
	Unwrap(ctx context.Context, w WrappedKey, aad []byte) ([]byte, error)
	// MAC computes an HMAC with a symmetric key held by the backend.
	MAC(ctx context.Context, ref KeyRef, purpose string, data []byte) ([]byte, error)
}
