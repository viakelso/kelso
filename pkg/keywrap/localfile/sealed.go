package localfile

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"viakelso.com/kelso/pkg/aead"
)

// A sealed keyring file holds the same content as a plain one, encrypted with a data key of its own that a key service
// (a KMS) wraps. Opening it takes one call to the service; after that the keyring works from memory, and its changes are
// written under the same data key without the service. So it protects copies of the file, not a running process.

// ErrSealed is returned by New for a sealed file, which only Open reads.
var ErrSealed = errors.New("localfile: the keyring file is sealed by a key service, and this command can't open one")

// ErrOtherRole is returned by Open for a file that was sealed for another program.
var ErrOtherRole = errors.New("localfile: the keyring file was sealed for another program")

// ErrSealChanged is the error of a change when another process sealed or unsealed the file since this keyring read it.
var ErrSealChanged = errors.New("localfile: the keyring was sealed or unsealed meanwhile; run the command again")

// maxSealedSize bounds a sealed file: its content is base64 and may have MaxFileSize bytes itself.
const maxSealedSize = MaxFileSize/3*4 + 64<<10

// Sealer wraps the data key of a keyring file with one key of a key service, which binds the context: Decrypt fails
// under another one.
type Sealer interface {
	// Backend and KeyID name the service and its key. The file records both.
	Backend() string
	KeyID() string
	Encrypt(ctx context.Context, plaintext []byte, sealContext map[string]string) ([]byte, error)
	Decrypt(ctx context.Context, ciphertext []byte, sealContext map[string]string) ([]byte, error)
}

// FindSealer returns the Sealer for the key a file names.
type FindSealer func(backend, keyID string) (Sealer, error)

type sealedFile struct {
	V      int         `json:"v"`
	Sealed *sealedBody `json:"sealed"`
}

type sealedBody struct {
	Backend string `json:"backend"`
	KeyID   string `json:"key_id"`
	// Role is the program the keyring belongs to. It and ID are the context the service binds.
	Role    string `json:"role"`
	ID      string `json:"id"`
	DataKey []byte `json:"data_key"` // wrapped by the service
	Content []byte `json:"content"`
}

func (b sealedBody) context() map[string]string {
	return map[string]string{"kelso:role": b.Role, "kelso:keyring": b.ID}
}

func (b sealedBody) aad() []byte {
	return aead.Frame("localfile.sealed", b.Backend, b.KeyID, b.Role, b.ID)
}

// seal is what an open keyring needs to write its file again.
type seal struct {
	body sealedBody // without Content
	key  []byte
}

func (s *seal) encode(content []byte) ([]byte, error) {
	body := s.body
	var err error
	if body.Content, err = aead.SealWithKey(s.key, content, body.aad()); err != nil {
		return nil, errors.New("localfile: seal keyring")
	}
	b, err := json.MarshalIndent(sealedFile{V: FormatVersion, Sealed: &body}, "", "  ")
	if err != nil {
		return nil, errors.New("localfile: encode keyring")
	}
	return append(b, '\n'), nil
}

func (s *seal) decode(b []byte) (file, error) {
	body, ok, err := decodeSealed(b)
	if err != nil {
		return file{}, err
	}
	if !ok {
		return file{}, errors.New("localfile: keyring file is not sealed")
	}
	content, err := aead.OpenWithKey(s.key, body.Content, body.aad())
	if err != nil {
		return file{}, errors.New("localfile: the sealed keyring file is damaged or was changed")
	}
	defer clear(content)
	return decode(content)
}

// decodeSealed reports whether b is a sealed file, and returns its parts.
func decodeSealed(b []byte) (sealedBody, bool, error) {
	var probe struct {
		Sealed json.RawMessage `json:"sealed"`
	}
	if json.Unmarshal(b, &probe) != nil || probe.Sealed == nil {
		return sealedBody{}, false, nil // decode says what is wrong with it
	}
	var f sealedFile
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil || d.More() || f.Sealed == nil {
		return sealedBody{}, true, errors.New("localfile: sealed keyring file is not valid JSON of the expected shape")
	}
	if f.V != FormatVersion {
		return sealedBody{}, true, errors.New("localfile: unsupported keyring format version")
	}
	s := *f.Sealed
	if s.Backend == "" || s.KeyID == "" || s.Role == "" || s.ID == "" || len(s.DataKey) == 0 {
		return sealedBody{}, true, errors.New("localfile: sealed keyring file is incomplete")
	}
	return s, true, nil
}

// newSeal makes a data key and has the service wrap it. It also has the service open it again: a key that this machine
// may only encrypt with would make a file that nobody here can open.
func newSeal(ctx context.Context, role string, by Sealer) (*seal, error) {
	if role == "" {
		return nil, errors.New("localfile: a sealed keyring needs a role")
	}
	id, key := make([]byte, 16), make([]byte, aead.KeySize)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	s := &seal{body: sealedBody{Backend: by.Backend(), KeyID: by.KeyID(), Role: role, ID: hex.EncodeToString(id)}, key: key}
	var err error
	if s.body.DataKey, err = by.Encrypt(ctx, key, s.body.context()); err != nil {
		return nil, fmt.Errorf("localfile: seal keyring: %w", err)
	}
	back, err := by.Decrypt(ctx, s.body.DataKey, s.body.context())
	if err != nil {
		return nil, fmt.Errorf("localfile: the key service sealed the keyring but doesn't open it again: %w", err)
	}
	if !bytes.Equal(back, key) {
		return nil, errors.New("localfile: the key service returned another key than it sealed")
	}
	return s, nil
}

// Open opens a keyring file, plain or sealed. For a sealed one it asks find for the key that the file names, and refuses
// a file of another role before it asks the service. Files have to be private, as for New.
func Open(ctx context.Context, path, role string, find FindSealer) (*Keyring, error) {
	path, b, err := read(path)
	if err != nil {
		return nil, err
	}
	body, sealed, err := decodeSealed(b)
	if err != nil {
		return nil, err
	}
	if !sealed {
		return openPlain(path, b)
	}
	if body.Role != role {
		return nil, fmt.Errorf("%w: %q", ErrOtherRole, body.Role)
	}
	by, err := find(body.Backend, body.KeyID)
	if err != nil {
		return nil, fmt.Errorf("localfile: open the sealed keyring: %w", err)
	}
	key, err := by.Decrypt(ctx, body.DataKey, body.context())
	if err != nil {
		return nil, fmt.Errorf("localfile: open the sealed keyring: %w", err)
	}
	if len(key) != aead.KeySize {
		return nil, errors.New("localfile: the sealed keyring's data key has the wrong size")
	}
	s := &seal{key: key}
	f, err := s.decode(b)
	if err != nil {
		return nil, err
	}
	s.body, s.body.Content = body, nil
	return &Keyring{path: path, f: f, seal: s}, nil
}

// SealedBy returns the service and key that seal the file; false for a plain one.
func (k *Keyring) SealedBy() (backend, keyID string, ok bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.seal == nil {
		return "", "", false
	}
	return k.seal.body.Backend, k.seal.body.KeyID, true
}

// Seal replaces the file by one sealed by a key of a service, under a new data key. It works on a plain and on a sealed
// keyring. Copies made before keep what they had: the caller rotates the keys if such a copy may be in other hands.
func (k *Keyring) Seal(ctx context.Context, role string, by Sealer) error {
	s, err := newSeal(ctx, role, by)
	if err != nil {
		return err
	}
	return k.reseal(s)
}

// Unseal replaces the file by a plain one.
func (k *Keyring) Unseal() error { return k.reseal(nil) }

func (k *Keyring) reseal(s *seal) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.removeLeftovers(); err != nil { // they may hold the keys as the file had them before
		return err
	}
	return k.commitAs(k.f, s)
}

// checkSeal refuses a change when the file was sealed or unsealed since this keyring read it: writing it back as it was
// would undo that, and put the keys on the disk in the clear. Called with mu held.
func (k *Keyring) checkSeal() error {
	b, err := os.ReadFile(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("localfile: read keyring: %w", err)
	}
	body, _, err := decodeSealed(b)
	if err != nil {
		return err
	}
	id := ""
	if k.seal != nil {
		id = k.seal.body.ID
	}
	if body.ID != id {
		return ErrSealChanged
	}
	return nil
}

// Inspect returns the service and key that seal the file at path, without asking the service; "" for a plain one.
func Inspect(path string) (backend, keyID string, err error) {
	_, b, err := read(path)
	if err != nil {
		return "", "", err
	}
	body, _, err := decodeSealed(b)
	return body.Backend, body.KeyID, err
}

// Content returns the keyring as a plain file holds it, for an export that protects it in another way.
func (k *Keyring) Content() ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return encode(k.f)
}

// CreateFrom writes a new keyring file with the given content (Content), or an empty one for nil: sealed for role when by
// isn't nil, so that the keys never reach the disk in the clear. Like Create it refuses to overwrite a file.
func CreateFrom(ctx context.Context, path string, content []byte, role string, by Sealer) error {
	f := file{V: FormatVersion, Keys: []fileKey{}}
	if content != nil {
		var err error
		if f, err = decode(slices.Clone(content)); err != nil {
			return err
		}
	}
	b, err := encode(f)
	if err != nil {
		return err
	}
	if by != nil {
		s, err := newSeal(ctx, role, by)
		if err != nil {
			return err
		}
		if b, err = s.encode(b); err != nil {
			return err
		}
	}
	return create(path, b)
}
