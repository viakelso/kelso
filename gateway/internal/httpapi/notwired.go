package httpapi

import (
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// notWired is what an identity or team route answers while the service behind it isn't wired.
func notWired(service string) error {
	return kelso.New(problem.Internal, "not wired: "+service)
}
