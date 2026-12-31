package core

import (
	"context"
	"encoding/json"
)

// NoPolicyETag is the ETag of the permission settings while the workspace has no active policy version: they are the
// defaults, and settings sent with it as If-Match become the first version, only while there is still none. Any other
// version's ETag is a quoted hash, never this word.
const NoPolicyETag = `"` + NoActiveVersion + `"`

// PermissionSettings reads and changes the workspace's permission settings (30 Permission settings, ADR-0044):
// what agents may do per action category, the policy document's permissions section. Every change is a new active
// policy version. Implemented by the policy store.
type PermissionSettings interface {
	// Permissions returns the active settings, resolved per connection, with the shortcut they match and the
	// policy rules that combine with them. cons are the workspace's connections with their ops (for labels and
	// the overrides' current categories); locale picks the labels (DefaultLocale fallback).
	Permissions(ctx context.Context, wsp WorkspaceID, cons []PermissionConnection, locale string) (PermissionsView, error)
	// PutPermissions replaces the settings (a permissions section, JSON) as a new active version over the active
	// one whose ETag is ifMatch (conflict otherwise). A loosening needs stepUp: the caller verified a fresh passkey
	// assertion bound to this request, its body and If-Match (step_up_required otherwise, and nothing is stored); a
	// tightening activates at once. An allow or ask override sent without categories records the op's current
	// ones, from cons. Before the first version ifMatch is NoPolicyETag, and a loosening is one of the defaults.
	PutPermissions(ctx context.Context, wsp WorkspaceID, by PrincipalID, settings json.RawMessage, cons []PermissionConnection,
		ifMatch string, stepUp bool, locale string) (PermissionsView, error)
	// PreviewPermissions says what a draft of the settings would do, without storing anything: a summary sentence,
	// whether it loosens the active settings and how, and per connection and category the connection's actions
	// with what decides each.
	PreviewPermissions(ctx context.Context, wsp WorkspaceID, settings json.RawMessage, cons []PermissionConnection,
		locale string) (PermissionsPreview, error)
}

// PermissionConnection is a connection with the ops its connector has (the newest version of each), as the
// permission settings list them.
type PermissionConnection struct {
	Connection ConnectionRef
	Ops        []OpDef
}

// PermissionsView is GET /v1/admin/permissions (and the answer of a PUT).
type PermissionsView struct {
	Version int    `json:"version"`
	ETag    string `json:"-"`
	// Settings is the stored permissions section, written out (the four, high_risk_touch, confirm_by, services).
	Settings json.RawMessage `json:"settings"`
	// Shortcut names the shortcut the workspace's four permissions and confirm_by match, or "custom".
	Shortcut string `json:"shortcut"`
	// Steering is the workspace's protection against steering: off or ask.
	Steering string `json:"steering"`
	// SendAsYou is the workspace's "Send as you", resolved (30 Send as you).
	SendAsYou Outcome `json:"send_as_you"`
	PermissionReach
	Services []PermissionService `json:"services"`
	// Rules are the policy's own rules, which combine with the settings: the most restrictive outcome wins.
	Rules []PermissionRule `json:"rules"`
	// Changed, Widening and WideningReasons describe the change a PUT made (absent on GET).
	Changed         *bool    `json:"changed,omitempty"`
	Widening        *bool    `json:"widening,omitempty"`
	WideningReasons []string `json:"widening_reasons,omitempty"`
	// KeepsSettings: as PolicyVersion.KeepsSettings, of the change a PUT made.
	KeepsSettings []string `json:"keeps_settings,omitempty"`
}

// PermissionReach is how far the permissions reach, resolved: for marked actions (own_choice or follow), requests kelso
// doesn't recognise (deny, reads, reads_ask or allow) and tool definitions (pinned or any), and whether
// recognised sign-in codes, links and keys are held back or reach the agent marked (hold or mark).
type PermissionReach struct {
	Marked          string `json:"marked"`
	Unknown         string `json:"unknown"`
	ToolDefinitions string `json:"tool_definitions"`
	Sensitive       string `json:"sensitive"`
}

// PermissionService is one connection's resolved settings.
type PermissionService struct {
	Connection   string `json:"connection"`              // the label; the id when the caller can't see the connection
	ConnectionID string `json:"connection_id,omitempty"` // the key of its entry in the settings
	Connector    string `json:"connector,omitempty"`
	// Own says the connection has its own entry in the settings; otherwise it follows the workspace's.
	Own       bool    `json:"own"`
	Shortcut  string  `json:"shortcut"`
	Steering  string  `json:"steering"`    // its own value or the workspace's
	SendAsYou Outcome `json:"send_as_you"` // its own value, its own shortcut's or the workspace's
	PermissionReach
	// SensitiveHeldByRule: Sensitive is mark, and a lock or a data rule still holds some of it back.
	SensitiveHeldByRule bool                 `json:"sensitive_held_by_rule"`
	Permissions         map[string]Outcome   `json:"permissions"`
	ConfirmBy           map[string][]string  `json:"confirm_by"`
	Overrides           []PermissionOverride `json:"overrides"`
}

// PermissionOverride is a per-action override as stored, with the op's categories now.
type PermissionOverride struct {
	Op           string   `json:"op"`
	Label        string   `json:"label,omitempty"`
	Permission   Outcome  `json:"permission"`
	Categories   []string `json:"categories,omitempty"`
	Current      []string `json:"current_categories,omitempty"`
	ChangedSince bool     `json:"changed_since_set"`
}

// PermissionRule is a rule of the policy document.
type PermissionRule struct {
	ID          string   `json:"id"`
	Outcome     Outcome  `json:"outcome"`
	Connections []string `json:"connections,omitempty"` // the labels it is scoped to; absent: every connection
	Reason      string   `json:"reason,omitempty"`
}

// PermissionsPreview is POST /v1/admin/permissions/preview.
type PermissionsPreview struct {
	Summary         string             `json:"summary"`
	Shortcut        string             `json:"shortcut"`
	Steering        string             `json:"steering"`
	SendAsYou       PermissionCategory `json:"send_as_you"`
	Widening        bool               `json:"widening"`
	WideningReasons []string           `json:"widening_reasons"`
	KeepsSettings   []string           `json:"keeps_settings,omitempty"` // as PolicyVersion.KeepsSettings
	// PersonalReasons are why saving loosens each personal connection, whoever owns it: a change set lists them, as
	// who will confirm it isn't known yet.
	PersonalReasons []string                   `json:"-"`
	Settings        json.RawMessage            `json:"settings"`
	Categories      []PermissionCategory       `json:"categories"`
	Services        []PermissionServicePreview `json:"services"`
}

// PermissionCategory is one category's permission, with the actions in it for a connection.
type PermissionCategory struct {
	Category    string             `json:"category"`
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Permission  Outcome            `json:"permission"`
	Actions     []PermissionAction `json:"actions,omitempty"`
}

// PermissionServicePreview is one connection under a draft.
type PermissionServicePreview struct {
	Connection   string               `json:"connection"`
	ConnectionID string               `json:"connection_id,omitempty"`
	Connector    string               `json:"connector,omitempty"`
	Own          bool                 `json:"own"`
	Shortcut     string               `json:"shortcut"`
	Steering     string               `json:"steering"`
	SendAsYou    Outcome              `json:"send_as_you"`
	Categories   []PermissionCategory `json:"categories"`
}

// PermissionAction is one action of a connection: ops sharing a label (and categories and explicit flag) as one.
type PermissionAction struct {
	Label       string   `json:"label"`
	Description string   `json:"description,omitempty"`
	Ops         []string `json:"ops"`
	Categories  []string `json:"categories"`
	Explicit    bool     `json:"explicit"`
	// Permission is what the settings say for it, absent when they don't decide it (an explicit op under a
	// category's allow: only an override or a rule allows it).
	Permission Outcome `json:"permission,omitempty"`
	// DecidedBy is category, override (a per-action override) or rules (the settings don't decide it).
	DecidedBy string `json:"decided_by"`
	// Effective is what the settings give a call of it when they are stricter on an op it covers than Permission, the
	// setting of the action itself; DecidedAs names those ops.
	Effective Outcome  `json:"effective,omitempty"`
	DecidedAs []string `json:"decided_as,omitempty"`
	// ChangedSinceSet: an override was set when the op had fewer categories, so it follows its categories until
	// set again.
	ChangedSinceSet bool `json:"changed_since_set,omitempty"`
	// Coverage is what the whole policy does with a call of it (the coverage status of POST /v1/admin/policies:
	// coverage): covered, conditional, needs_rule or refused.
	Coverage string `json:"coverage"`
	// Rules are the policy's own rules that can match it, which combine with the settings.
	Rules []PermissionRule `json:"rules,omitempty"`
}
