package audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// EntryVersion is the v member of every entry.
const EntryVersion = 2

// reserved are the members Append writes itself; Fields may not set them.
var reserved = map[string]bool{"v": true, "kind": true, "event": true, "time": true, "tenant": true, "seq": true,
	tlog.MemberContentCommit: true}

// Reserved reports whether an entry's Fields may not set the member name (Append writes it itself).
func Reserved(name string) bool { return reserved[name] }

var kinds = map[core.AuditKind]bool{
	core.AuditCall: true, core.AuditRefusal: true, core.AuditApproval: true, core.AuditContent: true,
	core.AuditAdmin: true, core.AuditAuth: true, core.AuditConfig: true, core.AuditStaff: true, core.AuditSystem: true,
}

// Sensitive marks a value that must never reach the log (12 Entry shape: a sensitive field is replaced by
// ‹redacted:len› before hashing). It marshals to the redaction marker, wherever it sits in Fields.
type Sensitive string

// MarshalJSON implements json.Marshaler with the redaction marker.
func (s Sensitive) MarshalJSON() ([]byte, error) { return json.Marshal(Redacted(string(s))) }

// String returns the redaction marker, so a Sensitive value printed by mistake doesn't leak either.
func (s Sensitive) String() string { return Redacted(string(s)) }

// Redacted returns the marker that replaces a sensitive value: "‹redacted:N›" with N its length in characters.
func Redacted(s string) string { return fmt.Sprintf("‹redacted:%d›", utf8.RuneCountInString(s)) }

// QueryDigest is how query text appears in an entry (12 Entry shape: "the entry stores its length and a keyed
// hash, never the text").
type QueryDigest struct {
	Len int    `json:"len"`
	MAC string `json:"mac"` // hex HMAC-SHA-256 under the workspace MAC key, label "audit.query"
	// Key is the MAC key version that made MAC: digests compare only under the same version, so after keys rotate-mac
	// the same text has a new digest (ADR-0053).
	Key uint32 `json:"key,omitempty"`
}

// KeyedHash returns the digest of query text under the workspace's MAC key. It runs its own transaction: call it
// before store.WithWorkspace, not inside.
func (l *Log) KeyedHash(ctx context.Context, wsp core.WorkspaceID, text string) (QueryDigest, error) {
	mac, k, err := l.km.MAC(ctx, wsp, "audit.query", []byte(text))
	if err != nil {
		return QueryDigest{}, fmt.Errorf("audit: keyed hash: %w", err)
	}
	return QueryDigest{Len: utf8.RuneCountInString(text), MAC: hex.EncodeToString(mac), Key: k.Version}, nil
}

// prepared is an entry ready to insert.
type prepared struct {
	id    string
	kind  string
	entry []byte // canonical JSON (JCS) of the part that stays: the committed bytes, stored as they are
	index []byte // its jsonb copy for the filter queries (U+0000 replaced; never read back as the entry)
	salt  []byte
	// content is the canonical JSON of the rest, which entry commits to with contentSalt. There always is one.
	content     []byte
	contentSalt []byte
	commit      tlog.Hash
	leaf        tlog.Hash
}

// Markers that replace field values Append can't log as they are. Append is total for any valid workspace, kind and
// event but those of uncut, so an action that already happened is never left unlogged because of what its fields hold.
const (
	// Unencodable replaces a field value that doesn't encode as JSON (a NaN, a channel, a failing MarshalJSON).
	Unencodable = "‹unencodable›"
	// truncatedFmt replaces the largest field values while the entry is over maxCutBytes.
	truncatedFmt = "‹truncated:%d›"
)

// maxCutBytes is the size Append cuts a content down to, without the members it never cuts (kept), unless the entry is one
// of uncut.
const maxCutBytes = 16 << 10

// uncut names the events whose fields prove something only while they are whole. Append refuses such an entry when its
// content is over tlog.MaxContentBytes, and with it the change it records in the same transaction.
var uncut = map[string]bool{EventApprovalDecided: true}

// prepare validates an entry, splits it (parts.go), canonicalises both parts and computes their commitments. Field values
// are normalised so that what is committed round-trips exactly: a number JCS can't represent (an integer above 2^53 that
// isn't a float64) becomes its decimal string, a value that doesn't encode becomes Unencodable, and the largest values
// are truncated while the content is over maxCutBytes. An entry of uncut keeps every value or is refused.
func prepare(e core.AuditEntry, now time.Time) (prepared, error) {
	var p prepared
	if ids.Check(ids.PrefixWorkspace, string(e.Workspace)) != nil {
		return p, fmt.Errorf("%w: workspace", ErrBadEntry)
	}
	if !kinds[e.Kind] {
		return p, fmt.Errorf("%w: kind", ErrBadEntry)
	}
	if e.Event == "" || len(e.Event) > 100 || !utf8.ValidString(e.Event) || strings.ContainsRune(e.Event, 0) {
		return p, fmt.Errorf("%w: event", ErrBadEntry)
	}
	at := e.Time
	if at.IsZero() {
		at = now
	}
	body := make(map[string]json.RawMessage, len(e.Fields))
	for k, v := range e.Fields {
		if reserved[k] {
			return p, fmt.Errorf("%w: field %q is reserved", ErrBadEntry, k)
		}
		body[k] = encodeField(v)
	}
	fixed := map[string]any{
		"v": EntryVersion, "kind": string(e.Kind), "event": e.Event,
		"time": at.UTC().Format(time.RFC3339Nano), "tenant": string(e.Workspace),
	}
	entry, content := split(e.Event, body)
	for k, v := range fixed {
		entry[k], _ = json.Marshal(v) // plain strings and an int
	}
	second, err := canonicalPart(content, entry, tlog.CanonicalContent, maxCutBytes, uncut[e.Event])
	if err != nil {
		return p, err
	}
	salts := make([]byte, 2*tlog.SaltSize)
	if _, err := rand.Read(salts); err != nil {
		return p, fmt.Errorf("audit: salt: %w", err)
	}
	salt, contentSalt := salts[:tlog.SaltSize:tlog.SaltSize], salts[tlog.SaltSize:]
	contentCommit, err := tlog.ContentCommit(contentSalt, second)
	if err != nil {
		return p, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	entry[tlog.MemberContentCommit], _ = json.Marshal(hex.EncodeToString(contentCommit[:]))
	canon, err := canonicalPart(entry, nil, tlog.Canonical, tlog.MaxEntryBytes, false)
	if err != nil {
		return p, err
	}
	index, err := jsonbCopy(canon)
	if err != nil {
		return p, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	commit, err := tlog.Commit(salt, canon)
	if err != nil {
		return p, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	id := e.ID
	if id == "" {
		id = ids.New(ids.PrefixAuditEntry)
	} else if ids.Check(ids.PrefixAuditEntry, id) != nil {
		return p, fmt.Errorf("%w: id", ErrBadEntry)
	}
	return prepared{
		id: id, kind: string(e.Kind), entry: canon, index: index, salt: salt,
		content: second, contentSalt: contentSalt, commit: commit, leaf: tlog.Leaf(commit),
	}, nil
}

// encodeField encodes one field value as JSON that JCS accepts.
func encodeField(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		raw, _ = json.Marshal(Unencodable)
		return raw
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var x any
	if err := d.Decode(&x); err != nil {
		raw, _ = json.Marshal(Unencodable)
		return raw
	}
	out, err := json.Marshal(jcsSafe(x))
	if err != nil {
		out, _ = json.Marshal(Unencodable)
	}
	return out
}

// jcsSafe replaces numbers JCS rejects with their decimal text.
func jcsSafe(x any) any {
	switch v := x.(type) {
	case map[string]any:
		for k, e := range v {
			v[k] = jcsSafe(e)
		}
		return v
	case []any:
		for i, e := range v {
			v[i] = jcsSafe(e)
		}
		return v
	case json.Number:
		if _, err := tlog.Canonical([]byte(v)); err != nil {
			return string(v)
		}
		return v
	default:
		return v
	}
}

// canonicalPart canonicalises one part of an entry with canonical, which has the part's own limit. While the part is over
// cut bytes, without its members in kept, it truncates the largest value. A value whose name other holds too is an object
// that lies in both parts: it is cut inside, because a text in place of the object would contradict the other part. With
// whole it truncates nothing, and a part over canonical's limit is tlog.ErrEntryTooLarge.
func canonicalPart(part, other map[string]json.RawMessage, canonical func([]byte) ([]byte, error), cut int, whole bool) ([]byte, error) {
	for {
		canon, err := canonical(encodeMembers(part))
		if err != nil && (whole || !errors.Is(err, tlog.ErrEntryTooLarge)) {
			return nil, fmt.Errorf("%w: %w", ErrBadEntry, err)
		}
		size := len(canon)
		for k := range kept {
			size -= len(part[k])
		}
		if err == nil && (whole || size <= cut) {
			return canon, nil
		}
		outer, name, big := "", "", 32 // the largest value: part[outer][name], or part[name] without outer
		for k, v := range part {
			if reserved[k] || kept[k] {
				continue
			}
			if inner := object(v); inner != nil && other[k] != nil {
				for k2, v2 := range inner {
					if len(v2) > big {
						outer, name, big = k, k2, len(v2)
					}
				}
			} else if len(v) > big {
				outer, name, big = "", k, len(v)
			}
		}
		if name == "" {
			return nil, fmt.Errorf("%w: %w", ErrBadEntry, tlog.ErrEntryTooLarge)
		}
		mark, _ := json.Marshal(fmt.Sprintf(truncatedFmt, big))
		if outer == "" {
			part[name] = mark
			continue
		}
		inner := object(part[outer])
		inner[name] = mark
		part[outer] = encodeMembers(inner)
	}
}

// jsonbCopy returns the jsonb-storable copy of a canonical entry: Postgres rejects U+0000 in jsonb strings, so it
// becomes U+FFFD there. The copy only serves the filter queries; reads and verification use the canonical bytes.
func jsonbCopy(canon []byte) ([]byte, error) {
	if !bytes.Contains(canon, []byte(`\u0000`)) {
		return canon, nil
	}
	d := json.NewDecoder(bytes.NewReader(canon))
	d.UseNumber()
	var x any
	if err := d.Decode(&x); err != nil {
		return nil, err
	}
	return json.Marshal(noNUL(x))
}

func noNUL(x any) any {
	switch v := x.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[strings.ReplaceAll(k, "\x00", "\uFFFD")] = noNUL(e)
		}
		return out
	case []any:
		for i, e := range v {
			v[i] = noNUL(e)
		}
		return v
	case string:
		return strings.ReplaceAll(v, "\x00", "\uFFFD")
	default:
		return v
	}
}

// AppendOnly returns a Log that only appends, for a process that changes the database while no gateway runs. The next
// gateway numbers the entries and signs over them.
func AppendOnly(now func() time.Time) *Log { return &Log{cfg: Config{Now: now}} }

// Append implements core.AuditLog: it inserts the entry in the caller's transaction. The sequencer assigns its
// sequence number within ≤ 50 ms of the commit. It fails only for an invalid workspace, kind or event (caller bugs),
// a database error, or an entry of uncut that is too large (tlog.ErrEntryTooLarge); no other field value makes it fail
// (see prepare).
func (l *Log) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	if q == nil {
		return ErrNoQueries
	}
	if p, ok := core.PrincipalFrom(ctx); ok && p.Workspace == e.Workspace && p.ActingUser != nil {
		e.Fields = maps.Clone(e.Fields)
		if e.Fields == nil {
			e.Fields = map[string]any{}
		}
		if _, set := e.Fields["acting_user"]; !set {
			e.Fields["acting_user"] = p.ActingUser
		}
	}
	if via, ok := core.AdminViaFrom(ctx); ok {
		// An admin change made by a change set or in setup mode names it (30 Agent-driven setup).
		f := maps.Clone(e.Fields)
		if f == nil {
			f = map[string]any{}
		}
		if _, set := f["via"]; !set {
			f["via"] = via
		}
		e.Fields = f
	}
	p, err := prepare(e, l.now())
	if err != nil {
		return err
	}
	if err := q.InsertAuditEntry(ctx, store.InsertAuditEntryParams{
		WorkspaceID: string(e.Workspace), ID: p.id, Kind: p.kind, Body: p.entry, Entry: p.index, Salt: p.salt,
		Content: p.content, ContentSalt: p.contentSalt,
		CommitHash: p.commit[:], LeafHash: p.leaf[:],
	}); err != nil {
		return fmt.Errorf("audit: append: %w", err)
	}
	if l.cfg.Appended != nil {
		store.AfterCommit(store.Join(ctx, q), func(context.Context) { l.cfg.Appended(e.Workspace) })
	}
	return nil
}

// Event names this package defines.
const (
	EventApprovalDecided   = tlog.EventApprovalDecided
	EventPasskeyRegistered = tlog.EventPasskeyRegistered
	EventAppKeysSeen       = tlog.EventAppKeysSeen
	EventErased            = tlog.EventErased
	EventPruned            = tlog.EventPruned
)

// ApprovalDecided builds the approval.decided entry (08, 12 What is logged): the exact statement bytes st, the
// passkey evidence and the credential used, for `kelso audit verify-approval`. extra adds members (chain, op, …).
func ApprovalDecided(wsp core.WorkspaceID, apr core.ApprovalID, decider core.PrincipalID, decision string,
	statement, evidence, credentialID []byte, at time.Time, extra map[string]any) core.AuditEntry {
	f := maps.Clone(extra)
	if f == nil {
		f = map[string]any{}
	}
	f["approval"] = string(apr)
	f["decider"] = string(decider)
	f["decision"] = decision
	if len(evidence) == 0 {
		f["statement"] = statement
	}
	f["evidence"] = evidence
	f["credential_id"] = CredentialKey(credentialID)
	return core.AuditEntry{Workspace: wsp, Kind: core.AuditApproval, Event: EventApprovalDecided, Time: at, Fields: f}
}

// PasskeyRegistered builds the passkey.registered entry (auth): the public key an approval is later verified
// against, with the relying party it is bound to.
func PasskeyRegistered(wsp core.WorkspaceID, user core.UserID, credentialID, coseKey []byte, alg int,
	rpID, origin string, at time.Time) core.AuditEntry {
	return core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth, Event: EventPasskeyRegistered, Time: at, Fields: map[string]any{
		"user": string(user), "credential_id": CredentialKey(credentialID), "public_key": coseKey,
		"alg": alg, "rp_id": rpID, "origin": origin,
	}}
}

// CredentialKey is how a passkey credential id appears in entries: base64url without padding.
func CredentialKey(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

// ReceiptHash is the receipt member of a call entry: SHA-256 of the signed receipt bytes, hex.
func ReceiptHash(signedReceipt []byte) string {
	h := sha256.Sum256(signedReceipt)
	return hex.EncodeToString(h[:])
}
