package brokerlocal

// AllowChanges opens a ceiling for changes, requests kelso doesn't recognise and the service's own tools: what
// `kelso-broker join --allow-changes` does to the cap of new connections and `ceiling apply --allow-changes` to one
// connection. The other fields stay. It reports whether anything changed.
func AllowChanges(c *Ceiling) bool {
	if c.Access == AccessReadWrite && c.Raw == TierAllow && c.MCP == TierAllow {
		return false
	}
	c.Access, c.Raw, c.MCP = AccessReadWrite, TierAllow, TierAllow
	return true
}
