package main

import (
	"context"
	"errors"
	"net"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

type poolInputServer struct{ pool.SignInServer }

func inputServerError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pool.ErrDestinationNotAdmitted) || errors.Is(err, netguard.ErrBlocked) {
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
