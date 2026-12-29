package stack

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// AppSpec is an app the stack registers, as an admin would with `kelso-gateway admin apps add` (ADR-0031): every
// setting of the admin API's app registration (POST /v1/admin/apps), with its names and values, goes to that command,
// whose registry checks it as it checks the API's. Its keys are the app's own: the stack reads only the public JWKS.
type AppSpec struct {
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	// JWKSFile is a file holding the app's public key set (relative to the apps file's directory when read from one).
	JWKSFile string `json:"jwks_file,omitempty"`
	// JWKS is the key set inline, instead of JWKSFile.
	JWKS json.RawMessage `json:"jwks,omitempty"`
	// JWKSURL is an https URL serving the key set, instead of JWKSFile or JWKS. The gateway fetches it through its
	// SSRF guard (no loopback or private hosts) and trusts only the stack's CA, so an app on this machine gives
	// JWKSFile or JWKS.
	JWKSURL string   `json:"jwks_url,omitempty"`
	Scopes  []string `json:"scopes"`
	// Grants are the grants the app may use (the API's values; token-exchange stands for its URN). Empty: the
	// command's default, every grant open to apps.
	Grants         []string `json:"grants,omitempty"`
	Level          string   `json:"level,omitempty"`            // the app's ceiling; standard, the default, is the only one
	Automation     string   `json:"automation"`                 // interactive or automated
	MintTaintFloor string   `json:"mint_taint_floor,omitempty"` // none, base or high; required with agents:mint
	// SignedApprovalDecisions lets the app approve and reject held calls of the person it acts for with a decision
	// signed by its registered key (docs/design/35-client-approvals.md); approvals:decide and approvals:read_all
	// need it.
	SignedApprovalDecisions bool `json:"signed_approval_decisions,omitempty"`
	// ApprovalMaxAge is how old, in seconds, a signed decision and its step-up may be; 0: the gateway's default.
	ApprovalMaxAge int `json:"approval_max_age,omitempty"`
}

// RegisteredApp is a registered app: its client_id is what the app puts in its client assertions and in
// /oauth2/authorize.
type RegisteredApp struct {
	Name         string   `json:"name"`
	ClientID     string   `json:"client_id"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	Automation   string   `json:"automation"`
	// SignedApprovalDecisions and ApprovalMaxAge (seconds; 0: the default) as registered.
	SignedApprovalDecisions bool `json:"signed_approval_decisions,omitempty"`
	ApprovalMaxAge          int  `json:"approval_max_age,omitempty"`
}

// ReadAppSpecs reads a JSON array of AppSpec from path; a relative jwks_file is resolved against path's directory.
func ReadAppSpecs(path string) ([]AppSpec, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator names the file
	if err != nil {
		return nil, err
	}
	var specs []AppSpec
	if err := json.Unmarshal(b, &specs); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i := range specs {
		if f := specs[i].JWKSFile; f != "" && !filepath.IsAbs(f) {
			specs[i].JWKSFile = filepath.Join(filepath.Dir(path), f)
		}
	}
	return specs, nil
}

var reAppID = regexp.MustCompile(`(?m)^id\s+(app_[a-z0-9]+)\s*$`)

// RegisterApp registers an app with the host command, as the bootstrapped owner ("via": "host" in the audit log),
// and appends it to Apps. The command checks the settings, as the admin API's registration does. It is safe for
// concurrent use: each inline JWKS gets a file of its own.
func (s *Stack) RegisterApp(ctx context.Context, a AppSpec) (RegisteredApp, error) {
	jwksFile := a.JWKSFile
	if jwksFile != "" && len(a.JWKS) > 0 {
		return RegisteredApp{}, fmt.Errorf("app %q: jwks_file or jwks, not both", a.Name)
	}
	if len(a.JWKS) > 0 {
		s.appsMu.Lock()
		n := s.jwksSeq
		s.jwksSeq++
		s.appsMu.Unlock()
		var err error
		if jwksFile, err = s.file("jwks-"+fmt.Sprint(n)+".json", a.JWKS); err != nil {
			return RegisteredApp{}, err
		}
	}
	// The key source, like every other setting, is the command's to check: one of a file and a URL.
	args := []string{"admin", "apps", "add", "--name", a.Name, "--automation", a.Automation}
	if jwksFile != "" {
		args = append(args, "--jwks-file", jwksFile)
	}
	if a.JWKSURL != "" {
		args = append(args, "--jwks-url", a.JWKSURL)
	}
	for _, u := range a.RedirectURIs {
		args = append(args, "--redirect-uri", u)
	}
	for _, sc := range a.Scopes {
		args = append(args, "--scope", sc)
	}
	for _, g := range a.Grants {
		args = append(args, "--grant", g)
	}
	if a.Level != "" {
		args = append(args, "--level", a.Level)
	}
	if a.MintTaintFloor != "" {
		args = append(args, "--mint-taint-floor", a.MintTaintFloor)
	}
	if a.SignedApprovalDecisions {
		args = append(args, "--signed-approval-decisions")
	}
	if a.ApprovalMaxAge != 0 {
		args = append(args, "--approval-max-age", strconv.Itoa(a.ApprovalMaxAge)+"s")
	}
	r := Run(ctx, s.gwEnv, "", s.cfg.Bins.Gateway, args...)
	if r.Err != nil {
		return RegisteredApp{}, fmt.Errorf("register app %q: %w\n%s", a.Name, r.Err, Tail(strings.TrimSpace(r.Stderr+"\n"+r.Stdout), 2000))
	}
	m := reAppID.FindStringSubmatch(r.Stdout)
	if m == nil {
		return RegisteredApp{}, fmt.Errorf("register app %q: no app id in:\n%s", a.Name, r.Stdout)
	}
	ra := RegisteredApp{Name: a.Name, ClientID: m[1], RedirectURIs: a.RedirectURIs, Scopes: a.Scopes,
		Automation: a.Automation, SignedApprovalDecisions: a.SignedApprovalDecisions, ApprovalMaxAge: a.ApprovalMaxAge}
	s.appsMu.Lock()
	s.Apps = append(s.Apps, ra)
	s.appsMu.Unlock()
	return ra, nil
}
