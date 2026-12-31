package managed

// Refusal is a row of the table in design 37 (Refusals). A test compares them.
type Refusal struct {
	CanPass     *bool  // nil: not given
	Error       string // the standard error at the token endpoint, "" when the code doesn't occur there
	TokenStatus int
	Status      int // of a request, 0 when it doesn't occur there
}

var (
	yes, no = true, false

	// Refusals are the codes a managing app meets. workspace_deleting says can_pass only while it can be restored.
	Refusals = map[string]Refusal{
		"invalid_client":       {&no, "invalid_client", 401, 0},
		"unauthenticated":      {nil, "", 0, 401},
		"assertion_invalid":    {&no, "invalid_grant", 400, 0},
		"keys_differ":          {&no, "invalid_request", 400, 0},
		"workspace_unknown":    {&no, "invalid_grant", 400, 404},
		"app_stopped":          {&yes, "unauthorized_client", 400, 403},
		"workspace_creating":   {&yes, "unauthorized_client", 400, 403},
		"workspace_suspended":  {&yes, "unauthorized_client", 400, 403},
		"workspace_deleting":   {&yes, "unauthorized_client", 400, 403},
		"workspace_deleted":    {&no, "invalid_grant", 400, 403},
		"user_unknown":         {&no, "invalid_grant", 400, 403},
		"user_disabled":        {&yes, "unauthorized_client", 400, 403},
		"ceiling_denied":       {&yes, "invalid_scope", 400, 403},
		"app_limit_reached":    {&yes, "temporarily_unavailable", 429, 429},
		"check_unavailable":    {&yes, "temporarily_unavailable", 503, 503},
		"internal":             {&yes, "server_error", 500, 500},
		"connect_code_invalid": {&no, "", 0, 403},
	}

	// WithHistory are the refusals that carry the history they were read from.
	WithHistory = []string{"workspace_deleted", "workspace_unknown", "user_unknown"}
)
