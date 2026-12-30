package tokens

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// DPoP (RFC 9449; 05 DPoP). A proof is a JWS with typ dpop+jwt and the public key in the jwk header. The verifier
// checks, in order: shape and algorithm, the signature with the embedded key, htm and htu against the normalised
// request, iat inside the proof window, the server nonce when nonces are on, ath when an access token is presented,
// and last jti against the replay cache (so a refused proof doesn't burn its jti).

// Proof window and skew (05: "jti is kept in a replay cache for the proof window (60 s)").
const (
	ProofWindow    = 60 * time.Second
	proofFutureMax = 5 * time.Second
	nonceEpoch     = 5 * time.Minute
	maxJTILen      = 128
)

// DPoP errors. errUseNonce asks the client to repeat the request with the nonce sent in DPoP-Nonce.
var (
	errProof    = errors.New("tokens: invalid DPoP proof")
	errUseNonce = errors.New("tokens: DPoP nonce required")
	errReplay   = errors.New("tokens: DPoP proof replayed")
)

// proof is a verified DPoP proof. Its jti is not yet recorded: the caller spends it (spend) once the credential
// presented with the proof has been checked, so proofs signed with throwaway keys and sent without a valid
// credential can't fill the replay cache.
type proof struct {
	key       crypto.PublicKey
	jkt       string
	replayKey string
	spent     bool
}

// spend records a verified proof's jti; a proof used a second time is a replay. A nil proof is nothing to spend, and a
// grant that runs again (withRefreshIDs) spends its own once.
func (s *Service) spend(pr *proof) error {
	if pr == nil || pr.spent {
		return nil
	}
	if !s.replay.add(pr.replayKey, s.now(), ProofWindow+proofFutureMax) {
		return errReplay
	}
	pr.spent = true
	return nil
}

// spendOAuth is spend for the token endpoints.
func (s *Service) spendOAuth(pr *proof) error {
	if err := s.spend(pr); err != nil {
		return oauthErr("invalid_dpop_proof", "replayed")
	}
	return nil
}

type dpopClaims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	ATH   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

// proofInput is what a proof is checked against.
type proofInput struct {
	wsp         ids.WorkspaceID
	proof       string
	method      string
	url         string
	accessToken string // when set, the proof must carry ath = base64url(SHA-256(token))
}

// verifyProof checks a DPoP proof. It returns errUseNonce when the proof is otherwise acceptable so far but lacks a
// current nonce, errReplay for a jti seen in the window, and errProof for everything else.
func (s *Service) verifyProof(ctx context.Context, in proofInput) (proof, error) {
	j, err := parseJWS(in.proof)
	if err != nil {
		return proof{}, errProof
	}
	if j.header.Typ != "dpop+jwt" || j.header.JWK == nil || j.header.Kid != "" {
		return proof{}, errProof
	}
	key, err := ParseJWK(j.header.JWK)
	if err != nil {
		return proof{}, errProof
	}
	if err := j.verify(key); err != nil {
		return proof{}, errProof
	}
	var c dpopClaims
	if err := strictJSON(j.payload, &c); err != nil {
		return proof{}, errProof
	}
	if c.JTI == "" || len(c.JTI) > maxJTILen || c.HTM != in.method || c.HTM == "" {
		return proof{}, errProof
	}
	want, err := normalizeHTU(in.url)
	if err != nil {
		return proof{}, errProof
	}
	got, err := normalizeHTU(c.HTU)
	if err != nil || got != want {
		return proof{}, errProof
	}
	now := s.now()
	iat := time.Unix(c.IAT, 0)
	if iat.Before(now.Add(-ProofWindow)) || iat.After(now.Add(proofFutureMax)) {
		return proof{}, errProof
	}
	if in.accessToken != "" {
		sum := sha256.Sum256([]byte(in.accessToken))
		if !hmac.Equal([]byte(c.ATH), []byte(b64.EncodeToString(sum[:]))) {
			return proof{}, errProof
		}
	} else if c.ATH != "" {
		return proof{}, errProof
	}
	if s.cfg.DPoPNonces {
		ok, err := s.nonces.valid(ctx, in.wsp, c.Nonce, now)
		if err != nil {
			return proof{}, err
		}
		if !ok {
			return proof{}, errUseNonce
		}
	} else if s.beforeBoot(iat) {
		return proof{}, errProof
	}
	jkt, err := Thumbprint(key)
	if err != nil {
		return proof{}, errProof
	}
	return proof{key: key, jkt: jkt, replayKey: "dpop|" + jkt + "|" + c.JTI}, nil
}

// proofLacksNonce reports whether a DPoP proof would be refused for its server nonce (use_dpop_nonce), looking at
// nothing else and spending nothing: the token endpoint asks before it authenticates a client, so a nonce
// challenge never spends a client assertion. A proof that can't be read doesn't lack a nonce here; verifyProof
// refuses it later. Without server nonces, or without a proof, nothing is lacking.
func (s *Service) proofLacksNonce(ctx context.Context, wsp ids.WorkspaceID, raw string) (bool, error) {
	if !s.cfg.DPoPNonces || raw == "" {
		return false, nil
	}
	j, err := parseJWS(raw)
	if err != nil {
		return false, nil
	}
	var c dpopClaims
	if strictJSON(j.payload, &c) != nil {
		return false, nil
	}
	ok, err := s.nonces.valid(ctx, wsp, c.Nonce, s.now())
	if err != nil {
		return false, err
	}
	return !ok, nil
}

// beforeBoot reports something issued before this process started, by its issuer's clock. The replay cache starts empty,
// so it may have been used already. It is for what carries no server nonce: actor tokens, and proofs when nonces are
// off. (A proof with a nonce needs no clock for this: nonces are this process's own, nonceSource.) Its times are whole
// seconds, and so is the comparison, which leaves two cases: something used in the second of the restart, or issued by a
// clock that runs ahead (by at most proofFutureMax) just before it, is accepted once more; and an issuer whose clock runs
// behind is refused until its clock has passed the start.
func (s *Service) beforeBoot(iat time.Time) bool { return iat.Unix() < s.boot.Unix() }

// normalizeHTU applies RFC 9449 §4.3: the URI without query and fragment, with scheme and host in lower case and
// the default port removed (RFC 3986 §6.2.2, §6.2.3).
func normalizeHTU(raw string) (string, error) {
	if raw == "" || len(raw) > 2048 {
		return "", errProof
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return "", errProof
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errProof
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, nil
}

// replayCache remembers single-use values (DPoP jti, actor token jti) until they expire. It is per process: a
// gateway running several replicas shares no cache, which widens a replay to the proof window on another replica (kelso
// runs one gateway per database). It starts empty, so what may have been used before the process started is refused: a
// proof by its nonce (nonceSource), the rest by its time (Service.beforeBoot). When full of live entries it refuses new ones, failing closed rather than forgetting.
type replayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	max     int
	lastGC  time.Time
}

func newReplayCache(max int) *replayCache {
	return &replayCache{entries: map[string]time.Time{}, max: max}
}

// add records key until now+ttl and reports whether it was new.
func (c *replayCache) add(key string, now time.Time, ttl time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.entries[key]; ok && now.Before(exp) {
		return false
	}
	if len(c.entries) >= c.max || now.Sub(c.lastGC) > ttl {
		for k, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, k)
			}
		}
		c.lastGC = now
		if len(c.entries) >= c.max {
			return false
		}
	}
	c.entries[key] = now.Add(ttl)
	return true
}

// nonceSource issues and checks stateless server nonces: base64url(epoch ‖ HMAC(workspace MAC key, workspace ‖ epoch ‖ boot)[:16])
// with 5-minute epochs; the current and the previous epoch are accepted. boot is a random value of this process, so a
// proof made for an earlier one, which this one's empty replay cache can't know, gets use_dpop_nonce: its client signs a
// new proof with the new nonce, whatever its clock says. MACs are cached per workspace and epoch for at most nonceRecheck: the MAC key
// can change inside an epoch (keys rotate-mac, ADR-0053), and after --revoke-previous no process may keep issuing or
// accepting nonces under the revoked key for the rest of the epoch.
type nonceSource struct {
	mac  func(ctx context.Context, wsp ids.WorkspaceID, label string, data []byte) ([]byte, error)
	boot [16]byte

	mu    sync.Mutex
	cache map[nonceKey]nonceTag
}

// nonceRecheck bounds how long a cached nonce MAC is used before it is made again under the workspace's current MAC
// key: a MAC key rotation reaches DPoP nonces within it.
const nonceRecheck = 30 * time.Second

type nonceTag struct {
	tag []byte
	at  time.Time
}

type nonceKey struct {
	wsp   ids.WorkspaceID
	epoch uint64
}

const nonceLabel = "kelso-dpop-nonce-v1"

func (n *nonceSource) tag(ctx context.Context, wsp ids.WorkspaceID, epoch uint64, now time.Time) ([]byte, error) {
	k := nonceKey{wsp, epoch}
	n.mu.Lock()
	if t, ok := n.cache[k]; ok && !now.Before(t.at) && now.Sub(t.at) < nonceRecheck {
		n.mu.Unlock()
		return t.tag, nil
	}
	n.mu.Unlock()
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], epoch)
	mac, err := n.mac(ctx, wsp, nonceLabel, slices.Concat([]byte(string(wsp)+"\x00"), data[:], n.boot[:]))
	if err != nil {
		return nil, err
	}
	if len(mac) < 16 {
		return nil, errors.New("tokens: nonce MAC too short")
	}
	t := mac[:16]
	n.mu.Lock()
	for old := range n.cache {
		if old.epoch+2 < epoch {
			delete(n.cache, old)
		}
	}
	n.cache[k] = nonceTag{tag: t, at: now}
	n.mu.Unlock()
	return t, nil
}

func epochOf(t time.Time) uint64 {
	u := t.Unix()
	if u < 0 {
		return 0
	}
	return uint64(u) / uint64(nonceEpoch/time.Second)
}

// current returns the nonce to hand out now.
func (n *nonceSource) current(ctx context.Context, wsp ids.WorkspaceID, now time.Time) (string, error) {
	e := epochOf(now)
	t, err := n.tag(ctx, wsp, e, now)
	if err != nil {
		return "", err
	}
	var buf [24]byte
	binary.BigEndian.PutUint64(buf[:8], e)
	copy(buf[8:], t)
	return b64.EncodeToString(buf[:]), nil
}

// valid reports whether this process issued nonce for this workspace in the current or the previous epoch.
func (n *nonceSource) valid(ctx context.Context, wsp ids.WorkspaceID, nonce string, now time.Time) (bool, error) {
	if len(nonce) != 32 {
		return false, nil
	}
	raw, err := b64.DecodeString(nonce)
	if err != nil || len(raw) != 24 {
		return false, nil
	}
	e := binary.BigEndian.Uint64(raw[:8])
	cur := epochOf(now)
	if e != cur && e+1 != cur {
		return false, nil
	}
	t, err := n.tag(ctx, wsp, e, now)
	if err != nil {
		return false, err
	}
	return hmac.Equal(t, raw[8:]), nil
}
