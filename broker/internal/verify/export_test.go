package verify

// SetFileProtocol sets the broker's file protocol for a test and returns the restore.
func SetFileProtocol(p uint32) (restore func()) {
	prev := fileProtocol
	fileProtocol = p
	return func() { fileProtocol = prev }
}

// WaitServiceQuestions returns once every watcher of a live question has ended it: its entry is gone and its notice owed.
func (e *Executor) WaitServiceQuestions() { e.live.watching.Wait() }

// Pinned exposes pinned (mcp.go) to the tests.
var Pinned = pinned
