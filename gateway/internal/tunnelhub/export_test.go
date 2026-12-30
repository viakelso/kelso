package tunnelhub

import "time"

// SetExpiryTimer lets a test make the timer that fires when a session's certificate expires.
func (c *Config) SetExpiryTimer(f func(time.Duration) *time.Timer) { c.expiryTimer = f }
