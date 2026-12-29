// Package atlassian is the atlassian connector's Go side (31 Several API surfaces): one
// connection per Atlassian site and one sign-in, with the site's products as surfaces. It assembles the ops of the
// jira surface (connectors/atlassian/jira) and the confluence surface (connectors/atlassian/confluence); the mcp
// surface (Atlassian's remote MCP server) has no typed ops. Its manifest is api/manifests/atlassian/v1.yaml.
//
// Op ids are atlassian.<surface>.<noun>.<verb>: the service is an op id's first segment everywhere (routing, CLI,
// catalogs) and the surface its second, which the manifest's lint checks against the surface's bases.
package atlassian

import (
	"viakelso.com/kelso/connectors/atlassian/confluence"
	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "atlassian"
	Major = 1
)

// Connector returns the atlassian connector's Go side: the Jira surface's ops, then Confluence's, in catalog order.
func Connector() kit.Connector {
	return kit.Connector{ID: ID, Major: Major, Ops: Ops(), Watches: jira.Watches()}
}

// Ops returns every op of the connector, in catalog order.
func Ops() []kit.AnyOp {
	return append(jira.Ops(), confluence.Ops()...)
}
