package jira

// Exported for the external tests.
var (
	IssueFields      = issueFields
	BuildJQL         = buildJQL
	CanonicalizeArgs = canonicalizeArgs
	MentionsIn       = mentionsIn
	MaxMentionID     = maxMentionID
	MaxMentions      = maxMentions
)

// DefaultMaxItems is max_items' default, for the settings test.
const DefaultMaxItems = defaultMaxItems
