// Package awskmstest is a stand-in for AWS KMS and the EC2 metadata service, for tests: no test talks to Amazon.
package awskmstest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap/awskms"
)

// Keys that every fake has, one for each program, and one in which the machine may only encrypt.
const (
	GatewayKey     = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-00000000000a"
	BrokerKey      = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-00000000000b"
	EncryptOnlyKey = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-00000000000c"
)

// Call is one request that KMS got.
type Call struct {
	Op, Key string
	Context map[string]string
}

// Fake answers both services on one address.
type Fake struct {
	mu       sync.Mutex
	keys     map[string][]byte
	disabled map[string]bool
	fail     []Failure
	calls    []Call
	creds    awskms.Credentials
	token    string
	noRole   bool
}

// Failure is an answer that KMS gives instead of doing what was asked.
type Failure struct {
	Status int
	Type   string
}

// Start runs a fake and points this process's settings at it until the test ends.
func Start(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{keys: map[string][]byte{}, disabled: map[string]bool{}, token: random(t),
		creds: awskms.Credentials{ID: "AKIDEXAMPLE", Secret: random(t), Token: random(t)}}
	for _, k := range []string{GatewayKey, BrokerKey, EncryptOnlyKey} {
		f.keys[k] = make([]byte, aead.KeySize)
		if _, err := rand.Read(f.keys[k]); err != nil {
			t.Fatal(err)
		}
	}
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	for _, n := range awskms.CredentialVariables { // those of whoever runs the tests
		t.Setenv(n, "")
	}
	t.Setenv(awskms.Endpoint, s.URL)
	t.Setenv(awskms.MetadataEndpoint, s.URL)
	return f
}

func random(t testing.TB) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// Fail makes the next requests to KMS fail, one for each failure.
func (f *Fake) Fail(with ...Failure) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = append(f.fail, with...)
}

// Disable disables a key, or enables it again.
func (f *Fake) Disable(key string, disabled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disabled[key] = disabled
}

// NoRole takes the machine's role away.
func (f *Fake) NoRole() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noRole = true
}

// Role gives the machine its role back.
func (f *Fake) Role() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noRole = false
}

// Calls returns what KMS was asked so far.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// Secrets returns what must not appear in an error or a log.
func (f *Fake) Secrets() []string { return []string{f.creds.Secret, f.creds.Token, f.token} }

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const roles = "/latest/meta-data/iam/security-credentials/"
	switch {
	case r.URL.Path == "/latest/api/token":
		if r.Method != http.MethodPut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, f.token)
	case strings.HasPrefix(r.URL.Path, roles):
		switch {
		case r.Header.Get("X-aws-ec2-metadata-token") != f.token: // version 1 of the service is off
			w.WriteHeader(http.StatusUnauthorized)
		case f.noRole:
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == roles:
			_, _ = io.WriteString(w, "kelso-test")
		case r.URL.Path == roles+"kelso-test":
			_ = json.NewEncoder(w).Encode(f.creds) // #nosec G117 -- made up for this test
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	case r.URL.Path == "/" && r.Method == http.MethodPost:
		f.kms(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func refuse(w http.ResponseWriter, status int, name string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": name, "message": "arn:aws:sts::111122223333:assumed-role/kelso-test"})
}

func (f *Fake) kms(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.signed(r, body) {
		refuse(w, http.StatusBadRequest, "IncompleteSignatureException")
		return
	}
	var in struct {
		KeyID      string            `json:"KeyId"`
		Context    map[string]string `json:"EncryptionContext"`
		Plaintext  []byte            `json:"Plaintext"`
		Ciphertext []byte            `json:"CiphertextBlob"`
	}
	if json.Unmarshal(body, &in) != nil {
		refuse(w, http.StatusBadRequest, "SerializationException")
		return
	}
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	f.calls = append(f.calls, Call{Op: op, Key: in.KeyID, Context: in.Context})
	if len(f.fail) > 0 {
		x := f.fail[0]
		f.fail = f.fail[1:]
		refuse(w, x.Status, x.Type)
		return
	}
	key, ok := f.keys[in.KeyID]
	switch {
	case !ok:
		refuse(w, http.StatusBadRequest, "NotFoundException")
		return
	case f.disabled[in.KeyID]:
		refuse(w, http.StatusBadRequest, "DisabledException")
		return
	case op == "Decrypt" && in.KeyID == EncryptOnlyKey:
		refuse(w, http.StatusBadRequest, "AccessDeniedException")
		return
	}
	out := map[string]any{"KeyId": in.KeyID, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}
	var err error
	switch op {
	case "Encrypt":
		out["CiphertextBlob"], err = aead.SealWithKey(key, in.Plaintext, aad(in.Context))
	case "Decrypt":
		out["Plaintext"], err = aead.OpenWithKey(key, in.Ciphertext, aad(in.Context))
	default:
		refuse(w, http.StatusBadRequest, "UnknownOperationException")
		return
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, "InvalidCiphertextException")
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func aad(c map[string]string) []byte {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(c)) {
		parts = append(parts, k, c[k])
	}
	return aead.Frame(parts...)
}

// signed checks the request's signature by making it again. That the signature is what Amazon expects, a test of awskms
// checks with the values that Amazon publishes.
func (f *Fake) signed(r *http.Request, body []byte) bool {
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil || time.Since(at).Abs() > 5*time.Minute {
		return false
	}
	again, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+r.Host+"/", bytes.NewReader(body)) // #nosec G704 -- never sent
	if err != nil {
		return false
	}
	again.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	again.Header.Set("X-Amz-Target", r.Header.Get("X-Amz-Target"))
	awskms.Sign(again, body, f.creds, "eu-central-1", "kms", at)
	return r.Header.Get("X-Amz-Security-Token") == f.creds.Token && r.Header.Get("Authorization") == again.Header.Get("Authorization")
}
