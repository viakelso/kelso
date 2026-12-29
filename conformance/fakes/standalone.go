package fakes

// StartStandalone starts the fakes outside a test (the dev stack, conformance/cmd/kelso-dev); Close stops them.
func StartStandalone() (*Env, error) { return start() }

// Close stops fakes started with StartStandalone.
func (e *Env) Close() { e.close() }
