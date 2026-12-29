// Package kelso is the Go SDK for the kelso gateway's public API (13 SDKs).
//
// The API types and the low-level client are generated from the OpenAPI document into package
// viakelso.com/kelso/sdk/go/api. This package adds what the document can't express:
//
//   - DPoP (RFC 9449) on every request, with server nonces and one retry after a nonce or token challenge
//     (Client.HTTPClient, Client.API);
//   - the device authorization flow (RFC 8628) and refresh-token rotation that is safe across processes sharing a
//     TokenStore;
//   - RFC 9457 problems as typed errors (*Problem) with the stable codes of api/problem;
//   - waiting for approvals (Client.WaitApproval) and the step-up request hash (StepUpRequestHash).
//
// Sealing a credential to a broker is in package viakelso.com/kelso/sdk/go/seal.
package kelso
