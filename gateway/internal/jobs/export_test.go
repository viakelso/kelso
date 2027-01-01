package jobs

// Early is how many workspaces have a wake that waits for them to be found.
func (r *Runner) Early() int { return len(r.awaited()) }
