package main

import (
	"context"
	"errors"
	"net"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
)

type poolInputServer struct{ pool.SignInServer }

// inputServerError is what a person who typed the server may know. A name that leads to an address where nothing may be sent gets the
// same code as one that doesn't exist: otherwise whoever can type names here could list those of the pool host's own network.
func inputServerError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pool.ErrDestinationNotAdmitted) {
		return &state.ChangeError{Code: "destination_not_admitted"}
	}
	return &state.ChangeError{Code: brokerlocal.CodeEndpointUnreachable}
}

func (s poolInputServer) Check(ctx context.Context) error {
	return inputServerError(s.SignInServer.Check(ctx))
}
func (s poolInputServer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := s.SignInServer.DialContext(ctx, network, address)
	return conn, inputServerError(err)
}
