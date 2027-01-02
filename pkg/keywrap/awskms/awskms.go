// Package awskms seals keyring files (pkg/keywrap/localfile) with a symmetric key of AWS KMS. It sends the two requests
// this takes, Encrypt and Decrypt, itself: the broker uses it, and Amazon's SDK would add seven modules to what the broker
// depends on (ADR-0069).
//
// The credentials are the machine's: the role of an EC2 instance or of a container, or what Amazon's usual variables give
// (credentials.go).
package awskms

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Backend is the name of this service in a sealed keyring file.
const Backend = "awskms"

// Endpoint is the variable, known from Amazon's tools, that names another address for KMS: a FIPS or a private one.
const Endpoint = "AWS_ENDPOINT_URL_KMS"

const (
	attemptTimeout = 10 * time.Second
	maxAnswer      = 64 << 10
	firstPause     = 250 * time.Millisecond
	longestPause   = 10 * time.Second
)

// reKeyARN takes the ARN of a key. An alias is refused: it can be moved to another key, which then doesn't open the file.
var reKeyARN = regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):kms:([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}):[0-9]{12}:key/[A-Za-z0-9-]{1,64}$`)

// ErrKeyARN is returned by New for anything but the ARN of a KMS key.
var ErrKeyARN = errors.New("awskms: the key must be named by its ARN, arn:aws:kms:REGION:ACCOUNT:key/ID (not an alias)")

// ErrPartition is returned by New for a key in a part of AWS that has other addresses than the ones known here.
var ErrPartition = errors.New("awskms: this part of AWS isn't supported, only arn:aws, arn:aws-us-gov and arn:aws-cn")

var rePartition = regexp.MustCompile(`^arn:aws-[a-z-]+:kms:`)

// Error is a refusal of KMS. It holds the error's name only, since the message names the account and the role.
type Error struct {
	Status int
	Type   string
}

func (e *Error) Error() string {
	s := fmt.Sprintf("awskms: KMS answered %s (HTTP %d)", e.Type, e.Status)
	switch e.Type {
	case "AccessDeniedException":
		s += ": this machine's role or access key may not use the KMS key for this; it needs kms:Encrypt and kms:Decrypt on it"
	case "DisabledException", "KMSInvalidStateException":
		s += ": the key is disabled or about to be deleted"
	case "NotFoundException":
		s += ": there is no such key"
	case "InvalidSignatureException":
		s += ": this machine's clock is wrong by more than a few minutes, or the secret access key is"
	case "InvalidCiphertextException", "IncorrectKeyException":
		s += ": this key didn't seal it, or it was changed"
	}
	return s
}

// passing reports whether the same request may succeed later.
func (e *Error) passing() bool {
	return e.Status >= 500 || e.Type == "ThrottlingException"
}

// Options changes how a Client works.
type Options struct {
	// Patience is how long a request is repeated while KMS or the machine's credentials can't be reached, or KMS is busy.
	// 0: one attempt.
	Patience time.Duration
	// Waiting is called once for a request that will be repeated, with what was wrong.
	Waiting func(error)
}

// Client uses one key. It is localfile.Sealer.
type Client struct {
	key, region string
	url         *url.URL
	hc          *http.Client
	creds       source
	opts        Options
	limit       time.Duration // for one attempt
}

// New returns a Client for the key with the given ARN. It sends nothing.
func New(keyARN string, opts Options) (*Client, error) {
	m := reKeyARN.FindStringSubmatch(keyARN)
	if m == nil {
		if rePartition.MatchString(keyARN) && !strings.HasPrefix(keyARN, "arn:aws-cn:") && !strings.HasPrefix(keyARN, "arn:aws-us-gov:") {
			return nil, ErrPartition
		}
		return nil, ErrKeyARN
	}
	host := "kms." + m[2] + ".amazonaws.com"
	if m[1] == "aws-cn" {
		host += ".cn"
	}
	u := &url.URL{Scheme: "https", Host: host, Path: "/"}
	if v := os.Getenv(Endpoint); v != "" {
		o, err := url.Parse(v)
		if err != nil || o.Host == "" || o.User != nil || o.RawQuery != "" || strings.Trim(o.Path, "/") != "" ||
			o.Scheme != "https" && (o.Scheme != "http" || !loopback(o.Hostname())) {
			return nil, errors.New("awskms: " + Endpoint + " must be an https:// address without a path")
		}
		u = &url.URL{Scheme: o.Scheme, Host: o.Host, Path: "/"}
	}
	creds, err := machine()
	if err != nil {
		return nil, err
	}
	return &Client{key: keyARN, region: m[2], url: u, creds: creds, opts: opts, limit: attemptTimeout, hc: &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, DisableKeepAlives: true},
		CheckRedirect: noRedirect,
	}}, nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Backend implements localfile.Sealer.
func (c *Client) Backend() string { return Backend }

// KeyID implements localfile.Sealer: the key's ARN.
func (c *Client) KeyID() string { return c.key }

type request struct {
	KeyID      string            `json:"KeyId"`
	Context    map[string]string `json:"EncryptionContext"`
	Plaintext  []byte            `json:"Plaintext,omitempty"`
	Ciphertext []byte            `json:"CiphertextBlob,omitempty"`
}

type answer struct {
	KeyID      string `json:"KeyId"`
	Plaintext  []byte `json:"Plaintext"`
	Ciphertext []byte `json:"CiphertextBlob"`
}

// Encrypt implements localfile.Sealer. KMS writes sealContext into its log in the clear.
func (c *Client) Encrypt(ctx context.Context, plaintext []byte, sealContext map[string]string) ([]byte, error) {
	a, err := c.call(ctx, "Encrypt", request{KeyID: c.key, Context: sealContext, Plaintext: plaintext})
	if err != nil {
		return nil, err
	}
	if len(a.Ciphertext) == 0 {
		return nil, errors.New("awskms: KMS answered without a ciphertext")
	}
	return a.Ciphertext, nil
}

// Decrypt implements localfile.Sealer.
func (c *Client) Decrypt(ctx context.Context, ciphertext []byte, sealContext map[string]string) ([]byte, error) {
	a, err := c.call(ctx, "Decrypt", request{KeyID: c.key, Context: sealContext, Ciphertext: ciphertext})
	if err != nil {
		return nil, err
	}
	if len(a.Plaintext) == 0 {
		return nil, errors.New("awskms: KMS answered without a plaintext")
	}
	return a.Plaintext, nil
}

// call sends a request, again with growing pauses while opts.Patience lasts and what went wrong may pass.
func (c *Client) call(ctx context.Context, op string, in request) (answer, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return answer{}, errors.New("awskms: encode the request")
	}
	defer clear(body)
	end, told := time.Now().Add(c.opts.Patience), false
	for pause := firstPause; ; pause = min(2*pause, longestPause) {
		a, err := c.attempt(ctx, op, body)
		if err == nil {
			return a, nil
		}
		var refused *Error
		if ctx.Err() != nil || errors.Is(err, errFinal) || errors.As(err, &refused) && !refused.passing() || time.Now().Add(pause).After(end) {
			return answer{}, err
		}
		if !told && c.opts.Waiting != nil {
			told = true
			c.opts.Waiting(err)
		}
		select {
		case <-ctx.Done():
			return answer{}, err
		case <-time.After(pause):
		}
	}
}

// errFinal marks an error that repeating the request doesn't change.
var errFinal = errors.New("")

func (c *Client) attempt(ctx context.Context, op string, body []byte) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, c.limit)
	defer cancel()
	cr, err := c.creds.get(ctx)
	if err != nil {
		return answer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url.String(), bytes.NewReader(body))
	if err != nil {
		return answer{}, errors.New("awskms: make the request")
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService."+op)
	Sign(req, body, cr, c.region, "kms", time.Now())
	res, err := c.hc.Do(req)
	if err != nil {
		return answer{}, fmt.Errorf("awskms: KMS can't be reached: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return answer{}, fmt.Errorf("awskms: read KMS's answer: %w", err)
	}
	defer clear(b)
	if res.StatusCode != http.StatusOK {
		return answer{}, &Error{Status: res.StatusCode, Type: errorType(b)}
	}
	var a answer
	if json.Unmarshal(b, &a) != nil {
		return answer{}, fmt.Errorf("awskms: KMS's answer isn't JSON%w", errFinal)
	}
	if a.KeyID != c.key {
		return answer{}, fmt.Errorf("awskms: KMS answered for another key%w", errFinal)
	}
	return a, nil
}

var reErrorType = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

// errorType is the name of KMS's error: "__type", with or without a namespace before "#".
func errorType(b []byte) string {
	var e struct {
		Type string `json:"__type"`
	}
	_ = json.Unmarshal(b, &e)
	name := e.Type[strings.LastIndexByte(e.Type, '#')+1:]
	if !reErrorType.MatchString(name) {
		return "an error without a name"
	}
	return name
}

// Sign adds the headers of AWS Signature Version 4 to a request for the path "/" without a query, as all of KMS's are. Every
// header that the request has is signed.
func Sign(r *http.Request, body []byte, cr Credentials, region, service string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	r.Header.Del("Authorization")
	r.Header.Set("X-Amz-Date", stamp)
	if cr.Token != "" {
		r.Header.Set("X-Amz-Security-Token", cr.Token)
	}
	values := map[string]string{"host": r.URL.Host}
	for n := range r.Header {
		values[strings.ToLower(n)] = strings.TrimSpace(r.Header.Get(n))
	}
	names := slices.Sorted(maps.Keys(values))
	var canonical strings.Builder
	canonical.WriteString(r.Method + "\n/\n\n")
	for _, n := range names {
		canonical.WriteString(n + ":" + values[n] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical.WriteString("\n" + signed + "\n" + hexSum(body))
	scope := day + "/" + region + "/" + service + "/aws4_request"
	text := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hexSum([]byte(canonical.String()))
	key := []byte("AWS4" + cr.Secret)
	for _, part := range []string{day, region, service, "aws4_request", text} {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(part))
		key = m.Sum(nil)
	}
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+cr.ID+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(key))
}

func hexSum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
