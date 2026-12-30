package mcpserver

import "time"

// SetMaxListen replaces MaxListen for the streams opened from now on.
func SetMaxListen(s *Server, d time.Duration) { s.maxListen = d }

// Listening returns how many subscriptions/listen streams are acknowledged and watching for catalog changes.
func Listening(s *Server) int64 { return s.listening.Load() }

// OnListenRead makes f run after a listen stream's session read the catalog and before the stream is
// acknowledged: the window in which a catalog change must still reach the stream.
func OnListenRead(s *Server, f func()) { s.listenRead = f }

// OnInstallStep makes f run before each change a refresh makes to a session's tools (each tool added or replaced,
// the removals): a slow refresh, whose changes the protocol layer would otherwise announce more than once.
func OnInstallStep(s *Server, f func()) { s.installStep = f }
