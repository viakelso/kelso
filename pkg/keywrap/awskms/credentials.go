package awskms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// CredentialVariables are Amazon's usual variables for an access key: its id, its secret, and the token of a temporary one.
// They come before the machine's role, as in Amazon's own tools.
var CredentialVariables = [3]string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}

// Variables with which Amazon's container services and tools say where the machine's credentials are.
const (
	MetadataEndpoint    = "AWS_EC2_METADATA_SERVICE_ENDPOINT"
	containerRelative   = "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
	containerFull       = "AWS_CONTAINER_CREDENTIALS_FULL_URI"
	containerToken      = "AWS_CONTAINER_AUTHORIZATION_TOKEN"      //nolint:gosec // a variable's name
	containerTokenFile  = "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE" //nolint:gosec // a variable's name
	metadataTimeout     = 3 * time.Second
	metadataTokenHeader = "X-aws-ec2-metadata-token" //nolint:gosec // a header's name
	maxCredentials      = 64 << 10
)

// Credentials sign a request. Those of a machine's role are temporary and have a Token.
type Credentials struct {
	ID     string `json:"AccessKeyId"`
	Secret string `json:"SecretAccessKey"`
	Token  string `json:"Token"`
}

// source gets the machine's credentials. Nothing is kept: a program needs them once at its start.
type source struct {
	given     bool // by CredentialVariables; before the others
	hc        *http.Client
	base      string // of the instance metadata service
	container string // the address a container service named; before base
}

// machine finds out where the credentials are. A role's travel over plain HTTP, so only over addresses of the machine itself.
func machine() (source, error) {
	s := source{base: "http://169.254.169.254", hc: &http.Client{Timeout: metadataTimeout, CheckRedirect: noRedirect,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}}
	if id, secret := os.Getenv(CredentialVariables[0]), os.Getenv(CredentialVariables[1]); id != "" || secret != "" {
		if id == "" || secret == "" {
			return source{}, errors.New("awskms: " + CredentialVariables[0] + " and " + CredentialVariables[1] + " go together: set both or none")
		}
		s.given = true
		return s, nil
	}
	if v := os.Getenv(MetadataEndpoint); v != "" {
		if !local(v, "169.254.169.254", "fd00:ec2::254") {
			return source{}, errors.New("awskms: " + MetadataEndpoint + " must be an address of this machine")
		}
		s.base = strings.TrimSuffix(v, "/")
	}
	if v := os.Getenv(containerRelative); v != "" {
		if !strings.HasPrefix(v, "/") {
			return source{}, errors.New("awskms: " + containerRelative + " must begin with a slash")
		}
		s.container = "http://169.254.170.2" + v
	} else if v := os.Getenv(containerFull); v != "" {
		if u, err := url.Parse(v); (err != nil || u.Scheme != "https" || u.Host == "") && !local(v, "169.254.170.2", "169.254.170.23", "fd00:ec2::23") {
			return source{}, errors.New("awskms: " + containerFull + " must be an https:// address or one of this machine")
		}
		s.container = v
	}
	return s, nil
}

// local reports whether v is an http:// address on the loopback interface or one of Amazon's given ones.
func local(v string, amazon ...string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil {
		return false
	}
	for _, a := range amazon {
		if ip.Equal(net.ParseIP(a)) {
			return true
		}
	}
	return ip.IsLoopback()
}

func (s source) get(ctx context.Context) (Credentials, error) {
	if s.given {
		v := CredentialVariables
		return Credentials{ID: os.Getenv(v[0]), Secret: os.Getenv(v[1]), Token: os.Getenv(v[2])}, nil
	}
	if s.container != "" {
		return s.fromContainer(ctx)
	}
	token, err := s.fetch(ctx, http.MethodPut, s.base+"/latest/api/token", "X-aws-ec2-metadata-token-ttl-seconds", "60")
	if err != nil {
		return Credentials{}, fmt.Errorf("awskms: no credentials from this machine (the EC2 metadata service; for a container its hop limit has to be 2): %w", err)
	}
	const roles = "/latest/meta-data/iam/security-credentials/"
	b, err := s.fetch(ctx, http.MethodGet, s.base+roles, metadataTokenHeader, string(token))
	if err != nil {
		return Credentials{}, fmt.Errorf("awskms: this machine seems to have no IAM role: %w", err)
	}
	role, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	if !reRole.MatchString(role) {
		return Credentials{}, errors.New("awskms: this machine has no IAM role")
	}
	if b, err = s.fetch(ctx, http.MethodGet, s.base+roles+url.PathEscape(role), metadataTokenHeader, string(token)); err != nil {
		return Credentials{}, fmt.Errorf("awskms: the credentials of this machine's role: %w", err)
	}
	return parseCredentials(b)
}

var reRole = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,128}$`)

func (s source) fromContainer(ctx context.Context) (Credentials, error) {
	token := os.Getenv(containerToken)
	if p := os.Getenv(containerTokenFile); p != "" {
		b, err := os.ReadFile(p) // #nosec G304 G703 -- the container service names it
		if err != nil {
			return Credentials{}, fmt.Errorf("awskms: %s: %w", containerTokenFile, err)
		}
		token = strings.TrimSpace(string(b))
	}
	b, err := s.fetch(ctx, http.MethodGet, s.container, "Authorization", token)
	if err != nil {
		return Credentials{}, fmt.Errorf("awskms: the credentials of this container's role: %w", err)
	}
	return parseCredentials(b)
}

func (s source) fetch(ctx context.Context, method, address, header, value string) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, errors.New("the address can't be read")
	}
	if value != "" {
		r.Header.Set(header, value)
	}
	res, err := s.hc.Do(r)
	if err != nil {
		if u := (*url.Error)(nil); errors.As(err, &u) { // it names the address, and a container's is a secret
			err = u.Err
		}
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxCredentials))
}

func parseCredentials(b []byte) (Credentials, error) {
	var c Credentials
	if json.Unmarshal(b, &c) != nil || c.ID == "" || c.Secret == "" {
		return Credentials{}, errors.New("awskms: the machine's credentials can't be read")
	}
	return c, nil
}
