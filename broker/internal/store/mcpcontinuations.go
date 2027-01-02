package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// The private material may be 2 MiB; sealing and authenticated binding metadata need bounded room beside it.
const maxMCPContinuationRowBytes = 3 << 20

var bucketMCPContinuations = []byte("mcp_continuations")

var (
	// ErrMCPClaimed means that a round is no longer waiting. It must not be sent again, including after a restart.
	ErrMCPClaimed                    = errors.New("store: MCP confirmation was already claimed")
	ErrMCPContinuationMaxBytes       = errors.New("mcp_continuation_max_bytes exceeded")
	ErrMCPContinuationsPerConnection = errors.New("mcp_continuations_per_connection exceeded")
	// ErrMCPExpired means the held round's service or local deadline ended. It is not permission to start a new call.
	ErrMCPExpired = errors.New("store: MCP confirmation expired")
)

// MCPBinding is the immutable identity of one held server call. Consumer and Requester come from the verified grant.
// Lineage identifies the sign-in across renewal, using consent numbers where available and ciphertext otherwise.
type MCPBinding struct {
	Connection string   `cbor:"con"`
	Slot       string   `cbor:"slot"`
	Server     string   `cbor:"server"`
	Endpoint   string   `cbor:"endpoint"`
	Protocol   string   `cbor:"protocol"`
	Run        string   `cbor:"run,omitempty"`
	Tool       string   `cbor:"tool"`
	Requester  string   `cbor:"requester"`
	Consumer   string   `cbor:"consumer"`
	Use        string   `cbor:"use"`
	Operation  string   `cbor:"operation"`
	Round      uint32   `cbor:"round"`
	Chain      [32]byte `cbor:"chain"`
	Account    [32]byte `cbor:"account"`
	Descriptor [32]byte `cbor:"descriptor"`
	Definition [32]byte `cbor:"definition"`
	Arguments  [32]byte `cbor:"arguments"`
	Question   [32]byte `cbor:"question"`
	Lineage    [32]byte `cbor:"lineage"`
	Generation uint64   `cbor:"generation"`
}

// MCPStage is durable dispatch state, not the action's outcome. Dispatched without a recorded terminal result means
// unknown delivery or outcome; it never becomes pending again.
type MCPStage string

const (
	MCPPending    MCPStage = "pending"
	MCPDispatched MCPStage = "dispatched"
	MCPEnded      MCPStage = "ended"
)

// MCPContinuationMeta contains no question text, arguments, state or result. All its fields are authenticated by the
// sealed material's AAD, including stage and expiry, so editing metadata cannot make a dispatched round pending.
type MCPContinuationMeta struct {
	ID       string     `cbor:"id"`
	Binding  MCPBinding `cbor:"binding"`
	Stage    MCPStage   `cbor:"stage"`
	Deadline int64      `cbor:"deadline"`
	DropAt   int64      `cbor:"drop_at"`
	Answer   [32]byte   `cbor:"answer"`
}

type mcpContinuationRow struct {
	V    uint                `cbor:"v"`
	Meta MCPContinuationMeta `cbor:"meta"`
	KRef string              `cbor:"kref"`
	WDEK []byte              `cbor:"wdek"`
	CT   []byte              `cbor:"ct"`
}

// MCPContinuation holds private material only inside the broker. Its function field prevents JSON and fmt from
// disclosing the material, including when nested in a private field. Material returns an owned copy for explicit use.
type MCPContinuation struct {
	MCPContinuationMeta
	material func() []byte
	stamp    [32]byte
}

func (c *MCPContinuation) Material() []byte {
	if c == nil || c.material == nil {
		return nil
	}
	return slices.Clone(c.material())
}
func (c *MCPContinuation) Clear() {
	if c != nil && c.material != nil {
		clear(c.material())
		c.material = nil
	}
}

func mcpContinuationKey(con, id string) []byte { return []byte(con + "\x00" + id) }
func (s *Store) mcpContinuationAAD(meta MCPContinuationMeta) ([]byte, error) {
	encoded, err := dcbor.Marshal(meta)
	if err != nil {
		return nil, err
	}
	return aead.Frame(aead.PurposeCredential, s.workspace, s.group, "mcp-continuation-v1", string(encoded)), nil
}
func (s *Store) sealMCPContinuation(ctx context.Context, meta MCPContinuationMeta, material []byte) (mcpContinuationRow, error) {
	ref, err := s.storeKey(ctx)
	if err != nil {
		return mcpContinuationRow{}, err
	}
	aad, err := s.mcpContinuationAAD(meta)
	if err != nil {
		return mcpContinuationRow{}, err
	}
	sealed, err := aead.Seal(ctx, s.kw, ref, material, aad)
	if err != nil {
		return mcpContinuationRow{}, fmt.Errorf("store: seal MCP continuation: %w", err)
	}
	kref, err := aead.MarshalKeyRef(ref)
	return mcpContinuationRow{V: 1, Meta: meta, KRef: kref, WDEK: sealed.Wrapped.Ciphertext, CT: sealed.Ciphertext}, err
}
func decodeMCPContinuation(raw []byte, con, id string) (mcpContinuationRow, error) {
	var row mcpContinuationRow
	if dcbor.UnmarshalLong(raw, &row, maxMCPContinuationRowBytes) != nil || row.V != 1 || row.Meta.ID != id || row.Meta.Binding.Connection != con || row.Meta.Deadline <= 0 || row.Meta.DropAt <= 0 || row.Meta.Stage == MCPPending && row.Meta.DropAt < row.Meta.Deadline || row.Meta.Stage != MCPPending && row.Meta.Stage != MCPDispatched && row.Meta.Stage != MCPEnded {
		return row, fmt.Errorf("%w: MCP continuation row", ErrCorrupt)
	}
	return row, nil
}
func (t *Tx) putMCPContinuation(row mcpContinuationRow) error {
	if t.s.managed && row.KRef != string(t.tx.Bucket(bucketMeta).Get(keyStoreKey)) {
		return ErrKeyReplaced
	}
	raw, err := dcbor.Marshal(row)
	if err != nil {
		return err
	}
	if len(raw) > maxMCPContinuationRowBytes {
		return fmt.Errorf("%w: %w", ErrInvalid, ErrMCPContinuationMaxBytes)
	}
	t.unsummed = t.s.managed
	return t.tx.Bucket(bucketMCPContinuations).Put(mcpContinuationKey(row.Meta.Binding.Connection, row.Meta.ID), raw)
}

// PutMCPContinuation seals one pending round. Bounds are supplied by the executor; excess is refused with its named
// limit and never truncated. The encoded row also has its own bound. The caller clears material after use.
// This does not authorize or send a continuation.
func (s *Store) PutMCPContinuation(ctx context.Context, binding MCPBinding, material []byte, deadline time.Time, maxBytes, maxPerConnection int, retention time.Duration) (string, error) {
	if _, err := mcpProtocolKey(binding.Connection, binding.Server, binding.Endpoint); err != nil {
		return "", err
	}
	if len(binding.Slot) > 256 || len(binding.Requester) > 256 || len(binding.Consumer) > 256 || len(binding.Tool) > 256 || len(binding.Run) > 64 {
		return "", fmt.Errorf("%w: MCP continuation binding", ErrInvalid)
	}
	if binding.Round == 0 || binding.Round > 8 || binding.Connection == "" || binding.Slot == "" || binding.Requester == "" || binding.Endpoint == "" || binding.Tool == "" || strings.ContainsRune(binding.Connection+binding.Slot, 0) || !validMCPVersion(binding.Protocol) || binding.Definition == ([32]byte{}) || binding.Arguments == ([32]byte{}) || binding.Question == ([32]byte{}) || binding.Lineage == ([32]byte{}) || len(material) == 0 || !deadline.After(s.now()) || maxBytes <= 0 || maxPerConnection <= 0 || retention <= 0 {
		return "", fmt.Errorf("%w: MCP continuation binding or limits", ErrInvalid)
	}
	if len(material) > maxBytes {
		return "", fmt.Errorf("%w: %w", ErrInvalid, ErrMCPContinuationMaxBytes)
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	id := hex.EncodeToString(nonce[:])
	meta := MCPContinuationMeta{ID: id, Binding: binding, Stage: MCPPending, Deadline: deadline.UnixMilli(), DropAt: deadline.Add(retention).UnixMilli()}
	lineage, fingerprint, err := s.MCPLineage(ctx, binding.Connection, binding.Slot)
	if err != nil {
		return "", err
	}
	if lineage != binding.Lineage {
		return "", ErrRetired
	}
	row, err := s.sealMCPContinuation(ctx, meta, material)
	if err != nil {
		return "", err
	}
	err = s.Update(func(tx *Tx) error {
		if _, ok, err := tx.Record(binding.Connection); err != nil {
			return err
		} else if !ok {
			return ErrNotFound
		}
		if err := tx.mcpBindingCurrent(binding, fingerprint); err != nil {
			return err
		}
		if err := tx.sweepMCPContinuations(s.now()); err != nil {
			return err
		}
		bucket := tx.tx.Bucket(bucketMCPContinuations)
		prefix := []byte(binding.Connection + "\x00")
		cursor := bucket.Cursor()
		count := 0
		for key, _ := cursor.Seek(prefix); bytes.HasPrefix(key, prefix); key, _ = cursor.Next() {
			count++
		}
		if count >= maxPerConnection {
			return fmt.Errorf("%w: %w", ErrInvalid, ErrMCPContinuationsPerConnection)
		}
		if bucket.Get(mcpContinuationKey(binding.Connection, id)) != nil {
			return ErrVersionConflict
		}
		return tx.putMCPContinuation(row)
	})
	return id, err
}

// MCPLineage identifies the credential's sign-in without binding its renewable token. Consents and their numbers
// survive renewal; a credential without either a generation or recorded consents has only its ciphertext identity.
// The fingerprint also returned is for a transaction's comparison after this read, not the long-lived binding.
func (s *Store) MCPLineage(ctx context.Context, con, slot string) ([32]byte, [32]byte, error) {
	credential, err := s.Credential(ctx, con, slot)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	defer credential.Secret.Clear()
	lineage, err := MCPLineageOf(credential)
	return lineage, credential.Fingerprint, err
}

// MCPLineageOf identifies the sign-in of the credential actually injected into a request. Comparing this at
// outbound admission prevents a replacement during preflight from answering another sign-in's held question.
func MCPLineageOf(credential Credential) ([32]byte, error) {
	if credential.Generation == 0 && len(credential.Consents) == 0 {
		return credential.Fingerprint, nil
	}
	type consentIdentity struct {
		Consumer   Consumer `cbor:"consumer"`
		Generation uint64   `cbor:"generation"`
		Account    string   `cbor:"account"`
	}
	identities := make([]consentIdentity, 0, len(credential.Consents))
	for _, consent := range credential.Consents {
		identities = append(identities, consentIdentity{consent.Consumer, consent.Generation, consent.Account})
	}
	slices.SortFunc(identities, func(a, b consentIdentity) int {
		return strings.Compare(a.Consumer.Kind+"\x00"+a.Consumer.ID, b.Consumer.Kind+"\x00"+b.Consumer.ID)
	})
	encoded, err := dcbor.Marshal(struct {
		Kind       string            `cbor:"kind"`
		Generation uint64            `cbor:"generation"`
		App        *App              `cbor:"app"`
		Consents   []consentIdentity `cbor:"consents"`
	}{credential.Kind, credential.Generation, credential.App, identities})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

func (t *Tx) mcpBindingCurrent(binding MCPBinding, fingerprint [32]byte) error {
	credential, ok, err := t.CredentialMeta(binding.Connection, binding.Slot)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	if credential.Fingerprint != fingerprint || credential.Generation != binding.Generation {
		return ErrRetired
	}
	return nil
}

// MCPContinuation opens a round without changing dispatch state. A dispatched row is a receipt of an attempt, not
// permission to repeat it. In particular a broker restart does not reset that state.
func (s *Store) MCPContinuation(ctx context.Context, con, id string) (*MCPContinuation, error) {
	var row mcpContinuationRow
	var stamp [32]byte
	err := s.View(func(tx *Tx) error {
		raw := tx.tx.Bucket(bucketMCPContinuations).Get(mcpContinuationKey(con, id))
		if raw == nil {
			return ErrNotFound
		}
		stamp = sha256.Sum256(raw)
		var err error
		row, err = decodeMCPContinuation(raw, con, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	if row.Meta.DropAt <= s.now().UnixMilli() {
		return nil, ErrMCPExpired
	}
	aad, err := s.mcpContinuationAAD(row.Meta)
	if err != nil {
		return nil, err
	}
	ref, err := aead.ParseKeyRef(row.KRef)
	if err != nil {
		return nil, fmt.Errorf("%w: MCP continuation key", ErrCorrupt)
	}
	material, err := aead.Open(ctx, s.kw, aead.Sealed{Ciphertext: row.CT, Wrapped: keywrap.WrappedKey{Ref: ref, Ciphertext: row.WDEK}}, aad)
	if err != nil {
		return nil, fmt.Errorf("store: open MCP continuation: %w", err)
	}
	return &MCPContinuation{MCPContinuationMeta: row.Meta, material: func() []byte { return material }, stamp: stamp}, nil
}

// ClaimMCPContinuation atomically records an attempt before any service request. Exactly one claimant wins. The
// caller has already checked its fresh grant, current access, policy and consent, and checked this binding matches.
func (s *Store) ClaimMCPContinuation(ctx context.Context, current *MCPContinuation, answer [32]byte) error {
	if current == nil || current.Stage != MCPPending || answer == ([32]byte{}) {
		return ErrMCPClaimed
	}
	if !s.now().Before(time.UnixMilli(current.Deadline)) {
		return ErrMCPExpired
	}
	meta := current.MCPContinuationMeta
	meta.Stage, meta.Answer = MCPDispatched, answer
	// If the process ends after committing dispatch, no terminal callback can start retention. Its claim is the
	// last known time; it must still be removed rather than waiting for the old question's possibly long deadline.
	meta.DropAt = s.now().Add(time.Duration(current.DropAt-current.Deadline) * time.Millisecond).UnixMilli()
	return s.changeMCPContinuation(ctx, current, meta, current.material)
}

// EndMCPContinuation records a known terminal result or an unsent refusal. It never dispatches anything. A caller
// that lost the service outcome may retain that unknown state, never a guessed failure or permission to dispatch again.
func (s *Store) EndMCPContinuation(ctx context.Context, current *MCPContinuation, material []byte, maxBytes int, retention time.Duration) error {
	if current == nil || current.Stage == MCPEnded {
		return ErrMCPClaimed
	}
	if maxBytes <= 0 || len(material) == 0 || len(material) > maxBytes {
		return fmt.Errorf("%w: %w", ErrInvalid, ErrMCPContinuationMaxBytes)
	}
	if retention <= 0 {
		return fmt.Errorf("%w: MCP continuation retention", ErrInvalid)
	}
	meta := current.MCPContinuationMeta
	meta.Stage = MCPEnded
	meta.DropAt = s.now().Add(retention).UnixMilli()
	return s.changeMCPContinuation(ctx, current, meta, func() []byte { return material })
}

func (s *Store) changeMCPContinuation(ctx context.Context, current *MCPContinuation, meta MCPContinuationMeta, material func() []byte) error {
	if material == nil {
		return ErrInvalid
	}
	var fingerprint [32]byte
	if current.Stage == MCPPending {
		lineage, nowFingerprint, err := s.MCPLineage(ctx, current.Binding.Connection, current.Binding.Slot)
		if err != nil {
			return err
		}
		if lineage != current.Binding.Lineage {
			return ErrRetired
		}
		fingerprint = nowFingerprint
	}
	row, err := s.sealMCPContinuation(ctx, meta, material())
	if err != nil {
		return err
	}
	return s.Update(func(tx *Tx) error {
		raw := tx.tx.Bucket(bucketMCPContinuations).Get(mcpContinuationKey(meta.Binding.Connection, meta.ID))
		if raw == nil {
			return ErrNotFound
		}
		if sha256.Sum256(raw) != current.stamp {
			return ErrMCPClaimed
		}
		stored, err := decodeMCPContinuation(raw, meta.Binding.Connection, meta.ID)
		if err != nil {
			return err
		}
		if stored.Meta != current.MCPContinuationMeta {
			return ErrMCPClaimed
		}
		if current.Stage == MCPPending {
			if !s.now().Before(time.UnixMilli(current.Deadline)) {
				return ErrMCPExpired
			}
			if err := tx.mcpBindingCurrent(current.Binding, fingerprint); err != nil {
				return err
			}
		}
		return tx.putMCPContinuation(row)
	})
}

// MCPContinuations is how many rounds of a connection are kept, as PutMCPContinuation counts them.
func (s *Store) MCPContinuations(con string) (n int, err error) {
	err = s.View(func(tx *Tx) error {
		prefix := []byte(con + "\x00")
		cursor := tx.tx.Bucket(bucketMCPContinuations).Cursor()
		for key, _ := cursor.Seek(prefix); bytes.HasPrefix(key, prefix); key, _ = cursor.Next() {
			n++
		}
		return nil
	})
	return n, err
}

// DropMCPContinuation removes a round nobody will answer or ask about. One that was answered stays.
func (s *Store) DropMCPContinuation(con, id string) error {
	return s.Update(func(tx *Tx) error {
		bucket, key := tx.tx.Bucket(bucketMCPContinuations), mcpContinuationKey(con, id)
		raw := bucket.Get(key)
		if raw == nil {
			return nil
		}
		row, err := decodeMCPContinuation(raw, con, id)
		if err != nil || row.Meta.Stage != MCPPending {
			return err
		}
		tx.unsummed = tx.s.managed
		return bucket.Delete(key)
	})
}

// DropMCPQuestion is DropMCPContinuation for a question of the protocol version stateless, whose connection the caller doesn't know.
func (s *Store) DropMCPQuestion(id, stateless string) error {
	con := ""
	err := s.View(func(tx *Tx) error {
		cursor := tx.tx.Bucket(bucketMCPContinuations).Cursor()
		for key, raw := cursor.First(); key != nil; key, raw = cursor.Next() {
			at, of, _ := strings.Cut(string(key), "\x00")
			if of != id {
				continue
			}
			row, err := decodeMCPContinuation(raw, at, id)
			if err == nil && row.Meta.Binding.Protocol == stateless {
				con = at
			}
			return err
		}
		return nil
	})
	if err != nil || con == "" {
		return err
	}
	return s.DropMCPContinuation(con, id)
}

// SweepMCPContinuations removes material after its retention deadline, never making a round available to send again.
func (s *Store) SweepMCPContinuations() error {
	return s.Update(func(tx *Tx) error { return tx.sweepMCPContinuations(s.now()) })
}
func (t *Tx) sweepMCPContinuations(now time.Time) error {
	cursor := t.tx.Bucket(bucketMCPContinuations).Cursor()
	for key, raw := cursor.First(); key != nil; key, raw = cursor.Next() {
		con, id, ok := strings.Cut(string(key), "\x00")
		if !ok {
			return fmt.Errorf("%w: MCP continuation key", ErrCorrupt)
		}
		row, err := decodeMCPContinuation(raw, con, id)
		if err != nil {
			return err
		}
		if row.Meta.DropAt <= now.UnixMilli() && !t.s.mcpContinuationActive(con, id) {
			if err := cursor.Delete(); err != nil {
				return err
			}
			t.unsummed = t.s.managed
		}
	}
	return nil
}

func (t *Tx) deleteMCPContinuations(con, slot string) error {
	prefix := []byte(con + "\x00")
	cursor := t.tx.Bucket(bucketMCPContinuations).Cursor()
	for key, raw := cursor.Seek(prefix); bytes.HasPrefix(key, prefix); key, raw = cursor.Next() {
		if slot != "" {
			_, id, _ := strings.Cut(string(key), "\x00")
			row, err := decodeMCPContinuation(raw, con, id)
			if err != nil {
				return err
			}
			if row.Meta.Binding.Slot != slot {
				continue
			}
		}
		if err := cursor.Delete(); err != nil {
			return err
		}
		t.unsummed = t.s.managed
	}
	return nil
}

func (t *Tx) rewrapMCPContinuations(ctx context.Context, next keywrap.KeyRef) error {
	bucket := t.tx.Bucket(bucketMCPContinuations)
	var rows []mcpContinuationRow
	if err := bucket.ForEach(func(key, raw []byte) error {
		con, id, ok := strings.Cut(string(key), "\x00")
		if !ok {
			return fmt.Errorf("%w: MCP continuation key", ErrCorrupt)
		}
		row, err := decodeMCPContinuation(raw, con, id)
		if err != nil {
			return err
		}
		rows = append(rows, row)
		return nil
	}); err != nil {
		return err
	}
	kref, err := aead.MarshalKeyRef(next)
	if err != nil {
		return err
	}
	for _, row := range rows {
		ref, err := aead.ParseKeyRef(row.KRef)
		if err != nil {
			return fmt.Errorf("%w: MCP continuation key", ErrCorrupt)
		}
		aad, err := t.s.mcpContinuationAAD(row.Meta)
		if err != nil {
			return err
		}
		sealed, err := aead.Rewrap(ctx, t.s.kw, aead.Sealed{Ciphertext: row.CT, Wrapped: keywrap.WrappedKey{Ref: ref, Ciphertext: row.WDEK}}, aad, next)
		if errors.Is(err, keywrap.ErrNotFound) || errors.Is(err, keywrap.ErrUnwrap) {
			if err := bucket.Delete(mcpContinuationKey(row.Meta.Binding.Connection, row.Meta.ID)); err != nil {
				return err
			}
			t.unsummed = true
			continue
		}
		if err != nil {
			return fmt.Errorf("store: rewrap MCP continuation: %w", err)
		}
		row.KRef, row.WDEK = kref, sealed.Wrapped.Ciphertext
		raw, err := dcbor.Marshal(row)
		if err != nil {
			return err
		}
		if err := bucket.Put(mcpContinuationKey(row.Meta.Binding.Connection, row.Meta.ID), raw); err != nil {
			return err
		}
		t.unsummed = true
	}
	return nil
}

func (t *Tx) deleteMCPContinuationsThrough(con, slot string, generation uint64) error {
	prefix := []byte(con + "\x00")
	cursor := t.tx.Bucket(bucketMCPContinuations).Cursor()
	for key, raw := cursor.Seek(prefix); bytes.HasPrefix(key, prefix); key, raw = cursor.Next() {
		_, id, _ := strings.Cut(string(key), "\x00")
		row, err := decodeMCPContinuation(raw, con, id)
		if err != nil {
			return err
		}
		if row.Meta.Binding.Slot != slot || row.Meta.Binding.Generation > generation {
			continue
		}
		if err := cursor.Delete(); err != nil {
			return err
		}
		t.unsummed = t.s.managed
	}
	return nil
}

// ProtectMCPContinuation keeps an in-flight response's sealed state until its known result is recorded. The guard
// is process-local: after a restart it cannot turn a durable dispatched row into permission to send again.
func (s *Store) ProtectMCPContinuation(con, id string) func() {
	key := string(mcpContinuationKey(con, id))
	s.questionMu.Lock()
	if s.activeQuestions == nil {
		s.activeQuestions = map[string]int{}
	}
	s.activeQuestions[key]++
	s.questionMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.questionMu.Lock()
			defer s.questionMu.Unlock()
			s.activeQuestions[key]--
			if s.activeQuestions[key] == 0 {
				delete(s.activeQuestions, key)
			}
		})
	}
}
func (s *Store) mcpContinuationActive(con, id string) bool {
	s.questionMu.Lock()
	defer s.questionMu.Unlock()
	return s.activeQuestions[string(mcpContinuationKey(con, id))] > 0
}

// StaleMCPQuestions returns bounded metadata for pending session-bound questions of earlier runs. Stateless
// continuations survive a restart and are excluded. Material is opened one row at a time by the caller.
func (s *Store) StaleMCPQuestions(run, stateless string, limit int) ([]MCPContinuationMeta, error) {
	if limit <= 0 || limit > 256 {
		return nil, ErrInvalid
	}
	var out []MCPContinuationMeta
	err := s.View(func(tx *Tx) error {
		cursor := tx.tx.Bucket(bucketMCPContinuations).Cursor()
		for key, raw := cursor.First(); key != nil && len(out) < limit; key, raw = cursor.Next() {
			parts := bytes.SplitN(key, []byte{0}, 2)
			if len(parts) != 2 {
				return ErrCorrupt
			}
			row, err := decodeMCPContinuation(raw, string(parts[0]), string(parts[1]))
			if err != nil {
				return err
			}
			if row.Meta.Stage == MCPPending && row.Meta.Binding.Protocol != stateless && row.Meta.Binding.Run != run {
				out = append(out, row.Meta)
			}
		}
		return nil
	})
	return out, err
}
