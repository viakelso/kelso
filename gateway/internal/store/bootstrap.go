package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Permission is one of the fixed permissions of the open build (14 Roles). Custom roles are a cloud feature; in the
// open build finer distinctions live in policy rules and connection membership.
type Permission string

// Permissions of the built-in roles.
const (
	PermOwnersManage       Permission = "owners.manage"        // transfer or add owners (step-up by both)
	PermMembersManage      Permission = "members.manage"       // manage members, except owners
	PermConnectionsManage  Permission = "connections.manage"   // shared connections
	PermConnectionsUse     Permission = "connections.use"      // use shared connections as membership allows
	PermConnectionPersonal Permission = "connections.personal" // create personal connections
	PermPoliciesManage     Permission = "policies.manage"      // widening needs step-up
	PermBrokersManage      Permission = "brokers.manage"
	PermAppsManage         Permission = "apps.manage"
	PermTokensMintOwn      Permission = "tokens.mint_own" //nolint:gosec // G101: a permission name, not a credential
	PermApprovalsDecide    Permission = "approvals.decide"
	PermAuditRead          Permission = "audit.read" // the full audit log and proofs
)

// Built-in role names (14 Roles).
const (
	RoleOwner    = "owner"
	RoleAdmin    = "admin"
	RoleApprover = "approver"
	RoleMember   = "member"
	RoleAuditor  = "auditor"
)

// BuiltinRoles maps each built-in role to its fixed permissions. The owner can do everything. Roles are additive:
// a user's permissions are the union over all their bindings, so the admin role holds only the "manage" permissions
// of 14 Roles, and an admin who also uses connections, mints agent tokens or decides approvals is bound to member
// or approver as well.
var BuiltinRoles = map[string][]Permission{
	RoleOwner: {
		PermOwnersManage, PermMembersManage, PermConnectionsManage, PermConnectionsUse, PermConnectionPersonal,
		PermPoliciesManage, PermBrokersManage, PermAppsManage, PermTokensMintOwn, PermApprovalsDecide, PermAuditRead,
	},
	RoleAdmin:    {PermMembersManage, PermConnectionsManage, PermPoliciesManage, PermBrokersManage, PermAppsManage},
	RoleApprover: {PermApprovalsDecide},
	RoleMember:   {PermConnectionPersonal, PermTokensMintOwn, PermConnectionsUse},
	RoleAuditor:  {PermAuditRead},
}

// builtinOrder fixes the insertion order, so bootstrap is deterministic.
var builtinOrder = []string{RoleOwner, RoleAdmin, RoleApprover, RoleMember, RoleAuditor}

// Provision adds something to a new workspace in the transaction that makes it; its ctx is joined to that (Join).
type Provision = func(ctx context.Context, q *Queries, wsp ids.WorkspaceID) error

// OnNewWorkspace has f run for each workspace that CreateWorkspace makes from now on, after its own Provision: for what a running
// gateway otherwise tells its workspaces only when it starts. Not safe while a workspace is being made.
func (s *Store) OnNewWorkspace(f Provision) { s.made = f }

// WorkspaceParams describe a workspace without its people.
type WorkspaceParams struct {
	// ID is for a workspace that is known elsewhere before it is made. Left empty, a new one is drawn.
	ID   ids.WorkspaceID
	Name string
	// Slug and Provision are as in BootstrapParams.
	Slug      string
	Provision func(ctx context.Context, q *Queries, wsp ids.WorkspaceID) error
}

// BootstrapParams describe the one workspace and its owner that `kelso-gateway init` creates.
type BootstrapParams struct {
	WorkspaceName string
	// Slug is the workspace's slug, a DNS label unique per instance (29 Workspace). init passes DefaultSlug; left
	// empty, it is derived from the new workspace's id ("wsp-…"), which no other workspace can hold.
	Slug        string
	OwnerHandle string
	OwnerName   string // display name, optional
	OwnerEmail  string // optional
	// OwnerAccount is the identity-side account (acc_…) the owner's membership belongs to (29 Membership): init
	// creates the account and writes its index row after this transaction (authn.InitInstance). Optional: without it
	// the owner is a users row with no account, which no web session can act as.
	OwnerAccount string
	// Provision runs last, inside the same transaction, e.g. to create the workspace's keys and their records
	// (gateway/internal/keys): its ctx is joined to it (Join). Optional.
	Provision func(ctx context.Context, q *Queries, wsp ids.WorkspaceID) error
}

// BootstrapResult are the ids Bootstrap created. The caller persists WorkspaceID in the gateway's configuration: the
// gateway runs as kelso_app, which can't list workspaces (row-level security hides every row until a workspace is set), so
// the configured workspace id is how it learns the workspace before its first query.
type BootstrapResult struct {
	WorkspaceID ids.WorkspaceID
	OwnerID     ids.UserID
}

// DefaultSlug is the slug of the workspace init creates unless it is named (29 The instance record).
const DefaultSlug = "default"

// ErrBootstrapInvalid wraps validation failures of WorkspaceParams and BootstrapParams.
var ErrBootstrapInvalid = errors.New("store: invalid bootstrap parameters")

// CreateWorkspace creates a workspace with the built-in roles and what p.Provision adds, in one transaction as the
// application role. It has no owner: nobody can act in it until a user holds the owner role. A slug another workspace
// holds is a unique violation (IsUniqueViolation). The workspace is listed in idn's directory first (AddWorkspace).
func (s *Store) CreateWorkspace(ctx context.Context, idn *Identity, p WorkspaceParams) (ids.WorkspaceID, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	wsp := p.ID
	if wsp == "" {
		wsp = ids.WorkspaceID(ids.New(ids.PrefixWorkspace))
	}
	if err := idn.AddWorkspace(ctx, wsp); err != nil {
		return "", fmt.Errorf("store: list the new workspace: %w", err)
	}
	err := s.WithWorkspace(ctx, wsp, func(q *Queries) error {
		if err := setupWorkspace(ctx, q, wsp, p); err != nil {
			return err
		}
		if err := p.provision(ctx, q, wsp); err != nil {
			return err
		}
		if s.made == nil {
			return nil
		}
		if err := s.made(Join(ctx, q), q, wsp); err != nil {
			return fmt.Errorf("store: a new workspace: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return wsp, nil
}

// Bootstrap creates a workspace as CreateWorkspace does, with one owner user and their workspace-wide owner binding
// (11 Tables), all in one transaction as the application role. It doesn't check for an existing workspace:
// kelso_app can't see other workspaces, so "only once" is the job of the configuration that stores the workspace id.
func (s *Store) Bootstrap(ctx context.Context, p BootstrapParams) (BootstrapResult, error) {
	if err := p.validate(); err != nil {
		return BootstrapResult{}, err
	}
	res := BootstrapResult{
		WorkspaceID: ids.WorkspaceID(ids.New(ids.PrefixWorkspace)),
		OwnerID:     ids.UserID(ids.New(ids.PrefixUser)),
	}
	err := s.WithWorkspace(ctx, res.WorkspaceID, func(q *Queries) error {
		w := p.workspace()
		if err := setupWorkspace(ctx, q, res.WorkspaceID, w); err != nil {
			return err
		}
		if err := createOwner(ctx, q, res, p); err != nil {
			return err
		}
		return w.provision(ctx, q, res.WorkspaceID)
	})
	if err != nil {
		return BootstrapResult{}, err
	}
	return res, nil
}

// setupWorkspace writes the workspace's row and its built-in roles.
func setupWorkspace(ctx context.Context, q *Queries, id ids.WorkspaceID, p WorkspaceParams) error {
	wsp := string(id)
	slug := cmp.Or(p.Slug, strings.ReplaceAll(strings.ToLower(wsp), "_", "-"))
	if _, err := q.CreateWorkspace(ctx, wsp, p.Name, slug); err != nil {
		return fmt.Errorf("store: bootstrap workspace: %w", err)
	}
	for _, name := range builtinOrder {
		perms := make([]string, len(BuiltinRoles[name]))
		for i, pm := range BuiltinRoles[name] {
			perms[i] = string(pm)
		}
		if _, err := q.CreateRole(ctx, CreateRoleParams{
			WorkspaceID: wsp, ID: ids.New(ids.PrefixRole), Name: name, Builtin: true, Permissions: perms,
		}); err != nil {
			return fmt.Errorf("store: bootstrap role %s: %w", name, err)
		}
	}
	return nil
}

// createOwner writes the first owner of a workspace that setupWorkspace made.
func createOwner(ctx context.Context, q *Queries, res BootstrapResult, p BootstrapParams) error {
	wsp := string(res.WorkspaceID)
	var email *string
	if p.OwnerEmail != "" {
		email = &p.OwnerEmail
	}
	if _, err := q.CreateUser(ctx, CreateUserParams{
		WorkspaceID: wsp, ID: string(res.OwnerID), Handle: p.OwnerHandle, DisplayName: p.OwnerName, Email: email,
	}); err != nil {
		return fmt.Errorf("store: bootstrap owner: %w", err)
	}
	if p.OwnerAccount != "" {
		if _, err := q.SetUserAccount(ctx, p.OwnerAccount, wsp, string(res.OwnerID)); err != nil {
			return fmt.Errorf("store: bootstrap owner account: %w", err)
		}
	}
	role, err := q.GetRoleByName(ctx, wsp, RoleOwner)
	if err != nil {
		return fmt.Errorf("store: bootstrap owner role: %w", err)
	}
	if _, err := q.CreateRoleBinding(ctx, CreateRoleBindingParams{
		WorkspaceID: wsp, ID: ids.New(ids.PrefixRoleBinding), UserID: string(res.OwnerID), RoleID: role.ID, Scope: "workspace",
	}); err != nil {
		return fmt.Errorf("store: bootstrap owner binding: %w", err)
	}
	return nil
}

func (p WorkspaceParams) provision(ctx context.Context, q *Queries, wsp ids.WorkspaceID) error {
	if p.Provision == nil {
		return nil
	}
	if err := p.Provision(Join(ctx, q), q, wsp); err != nil {
		return fmt.Errorf("store: bootstrap provision: %w", err)
	}
	return nil
}

func (p BootstrapParams) workspace() WorkspaceParams {
	return WorkspaceParams{Name: p.WorkspaceName, Slug: p.Slug, Provision: p.Provision}
}

func badParams(what string) error { return fmt.Errorf("%w: %s", ErrBootstrapInvalid, what) }

func (p WorkspaceParams) validate() error {
	if !text(p.Name, 1, 200) {
		return badParams("workspace name must be 1-200 characters of valid UTF-8")
	}
	if p.Slug != "" && !ValidSlug(p.Slug) {
		return badParams("workspace slug must be a DNS label: 1-63 lowercase letters, digits and hyphens, no hyphen at either end")
	}
	return nil
}

func (p BootstrapParams) validate() error {
	if err := p.workspace().validate(); err != nil {
		return err
	}
	if !handle(p.OwnerHandle) {
		return badParams("owner handle must be 1-64 characters of a-z, 0-9, '.', '_' or '-', starting with a letter or digit")
	}
	if !text(p.OwnerName, 0, 200) || !text(p.OwnerEmail, 0, 320) {
		return badParams("owner name or email too long or not valid UTF-8")
	}
	if p.OwnerAccount != "" && ids.Check(ids.PrefixAccount, p.OwnerAccount) != nil {
		return badParams("owner account must be an account id (acc_…)")
	}
	return nil
}

// ValidateRelyingParty checks the instance's WebAuthn relying party (identity.instance, written by init): origin is
// scheme://host[:port] with nothing else, https unless the host is localhost, and rpID is the origin's host name or a
// parent domain of it, never a top-level domain. It wraps ErrBootstrapInvalid.
func ValidateRelyingParty(rpID, origin string) error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrBootstrapInvalid, what) }
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
		u.Scheme+"://"+u.Host != origin {
		return bad("origin must be scheme://host[:port] with nothing else")
	}
	// WebAuthn needs a domain: an IP host can never have a valid RP id, so it is refused here rather than at the
	// first passkey enrolment.
	host := u.Hostname()
	if net.ParseIP(host) != nil {
		return bad("origin must name a host, not an IP address (WebAuthn has no RP id for IPs; use localhost)")
	}
	local := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return bad("origin must use https (http only for localhost)")
	}
	if rpID == "" || (host != rpID && !strings.HasSuffix(host, "."+rpID)) {
		return bad("rp id must be the origin's host name or a parent domain of it")
	}
	// A single-label RP id other than localhost is a top-level domain or public suffix; clients refuse it. Longer
	// public suffixes (co.uk) need the public suffix list, which the browser enforces at enrolment.
	if !strings.Contains(rpID, ".") && rpID != "localhost" {
		return bad("rp id must not be a top-level domain")
	}
	return nil
}

// ValidSlug reports whether s is a valid workspace slug: a DNS label of lowercase letters, digits and hyphens, 1-63
// characters, with no hyphen at either end. The bound is the protocol's (slugs appear in URLs and may appear in host
// names), as the CHECK on workspaces.slug requires.
func ValidSlug(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func text(s string, lo, hi int) bool {
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= lo && n <= hi && !strings.ContainsRune(s, 0)
}

func handle(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}
