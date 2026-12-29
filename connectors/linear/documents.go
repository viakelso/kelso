package linear

// The fixed GraphQL documents. Input reaches Linear only as variables. Reads are queries; each write sends the
// declared reads of linear.issue.get (and linear.comment.get) and then one mutation with one root field. A mutation's input object is written
// inline with one scalar variable per field (never a whole $input object), so the pinned document fixes which
// fields a write can set: a grant for linear.issue.labels.update can't change an issue's title, team or state.
// TestDocuments checks every document's operation type, name and root field, and that op code sends no other
// document; TestWriteDocumentFields the fields each mutation can set.

const pageFields = `pageInfo { hasNextPage endCursor }`

const issueFields = `id identifier title description url priority dueDate createdAt updatedAt completedAt canceledAt
archivedAt trashed team { key } state { id name type } assignee { id name } creator { id name }
labels(first: 50) { nodes { id name } pageInfo { hasNextPage } } ` + parentFields

// parentFields name an issue's parent (sub-issues, 1.9.0): its id, identifier and team, never its text, as the
// parent may be another team's.
const parentFields = `parent { id identifier team { key } }`

// childFields are what linear.issue.children.list reads of each sub-issue: an issue's fields without description
// and labels, so a page of 250 stays far inside Linear's 10 000 complexity points a query (labels(first: 50) on each
// would multiply it); linear.issue.get reads one child whole.
const childFields = `id identifier title url priority dueDate createdAt updatedAt completedAt canceledAt archivedAt
trashed team { key } state { id name type } assignee { id name } creator { id name } ` + parentFields

const commentFields = `id body url createdAt updatedAt user { id name } issue { id identifier team { key } }`

var (
	docTeams = doc{name: "Teams", text: `query Teams($first: Int!, $after: String) {
teams(first: $first, after: $after) { nodes { id key name description } ` + pageFields + ` } }`}

	docTeam = doc{name: "Team", text: `query Team($team: String!) {
teams(filter: {key: {eq: $team}}, first: 1) { nodes { id key name description } } }`}

	docStates = doc{name: "WorkflowStates", text: `query WorkflowStates($team: String!, $first: Int!, $after: String) {
workflowStates(filter: {team: {key: {eq: $team}}}, first: $first, after: $after) {
nodes { id name type color position team { key } } ` + pageFields + ` } }`}

	docLabels = doc{name: "IssueLabels", text: `query IssueLabels($team: String!, $first: Int!, $after: String) {
issueLabels(filter: {or: [{team: {key: {eq: $team}}}, {team: {null: true}}]}, first: $first, after: $after) {
nodes { id name color team { key } } ` + pageFields + ` } }`}

	docUsers = doc{name: "Users", text: `query Users($first: Int!, $after: String) {
users(first: $first, after: $after) { nodes { id name displayName email active } ` + pageFields + ` } }`}

	docIssues = doc{name: "Issues", text: `query Issues($filter: IssueFilter!, $first: Int!, $after: String) {
issues(filter: $filter, first: $first, after: $after, orderBy: updatedAt) { nodes { ` + issueFields + ` } ` +
		pageFields + ` } }`}

	docIssue = doc{name: "Issue", text: `query Issue($id: String!) { issue(id: $id) { ` + issueFields + ` } }`}

	docIssueChildren = doc{name: "IssueChildren", text: `query IssueChildren($id: String!, $first: Int!, $after: String) {
issue(id: $id) { id identifier team { key } children(first: $first, after: $after) { nodes { ` + childFields + ` } ` +
		pageFields + ` } } }`}

	docComment = doc{name: "Comment", text: `query Comment($id: String!) { comment(id: $id) { ` + commentFields + ` } }`}

	docIssueComments = doc{name: "IssueComments", text: `query IssueComments($id: String!, $first: Int!, $after: String) {
issue(id: $id) { id identifier team { key } comments(first: $first, after: $after) { nodes { ` + commentFields + ` } ` +
		pageFields + ` } } }`}

	docTeamComments = doc{name: "TeamComments", text: `query TeamComments($team: String!, $first: Int!, $after: String) {
comments(filter: {issue: {team: {key: {eq: $team}}}}, first: $first, after: $after, orderBy: createdAt) {
nodes { ` + commentFields + ` } ` + pageFields + ` } }`}

	docCommentCreate = doc{name: "CommentCreate", mutation: true, root: "commentCreate",
		text: `mutation CommentCreate($issue: String!, $body: String!) {
commentCreate(input: {issueId: $issue, body: $body}) { success comment { ` + commentFields + ` } } }`}

	docIssueCreate = doc{name: "IssueCreate", mutation: true, root: "issueCreate",
		text: `mutation IssueCreate($team: String!, $title: String!, $description: String, $labels: [String!], $assignee: String) {
issueCreate(input: {teamId: $team, title: $title, description: $description, labelIds: $labels, assigneeId: $assignee}) {
success issue { ` + issueFields + ` } } }`}

	docIssueSetState    = issueUpdateDoc("IssueSetState", `$state: String!`, `stateId: $state`)
	docIssueSetAssignee = issueUpdateDoc("IssueSetAssignee", `$assignee: String`, `assigneeId: $assignee`)
	docIssueSetLabels   = issueUpdateDoc("IssueSetLabels", `$add: [String!], $remove: [String!]`,
		`addedLabelIds: $add, removedLabelIds: $remove`)

	docViewer = doc{name: "Viewer", text: `query Viewer { viewer { id name displayName email active admin
organization { id name urlKey } } }`}

	docNotifications = doc{name: "Notifications", text: `query Notifications($first: Int!, $after: String, $archived: Boolean) {
notifications(first: $first, after: $after, includeArchived: $archived) { nodes { ` + notificationFields + ` } ` +
		pageFields + ` } }`}

	docReactionCreate = doc{name: "ReactionCreate", mutation: true, root: "reactionCreate",
		text: `mutation ReactionCreate($emoji: String!, $issue: String, $comment: String) {
reactionCreate(input: {emoji: $emoji, issueId: $issue, commentId: $comment}) { success reaction { id emoji } } }`}
)

// issueUpdateDoc is an issueUpdate mutation under its own operation name, one per write op, so the audit and the
// request hash name what the write does. Its input object is inline: fields are the only ones it can set, each
// from one scalar variable (a variable left out leaves its field unset).
func issueUpdateDoc(name, vars, fields string) doc {
	return doc{name: name, mutation: true, root: "issueUpdate", text: `mutation ` + name +
		`($id: String!, ` + vars + `) {
issueUpdate(id: $id, input: {` + fields + `}) { success issue { ` + issueFields + ` } } }`}
}

// documents lists every document op code may send (TestDocuments).
var documents = []doc{
	docTeams, docTeam, docStates, docLabels, docUsers, docIssues, docIssue, docIssueChildren, docComment, docIssueComments,
	docTeamComments, docViewer, docNotifications,
	docIssueCreate, docCommentCreate, docIssueUpdate, docIssueSetState, docIssueSetAssignee, docIssueSetLabels, docReactionCreate,
	docIssueUploads,                                      // download.go
	docIssueAttachments,                                  // links.go
	docFileUpload, docAttachmentCreate, docUploadComment, // upload.go
}
