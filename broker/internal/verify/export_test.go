package verify

// SetFileProtocol sets the broker's file protocol for a test and returns the restore.
func SetFileProtocol(p uint32) (restore func()) {
	prev := fileProtocol
	fileProtocol = p
	return func() { fileProtocol = prev }
}

// Pinned exposes pinned (mcp.go) to the tests.
var Pinned = pinned
