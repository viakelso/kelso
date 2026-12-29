# ADR-0005: Brokers dial out to the gateway over a ConnectRPC tunnel

- Status: accepted
- Date: 2026-12-05
- Related: [06 broker protocol](../design/06-broker-protocol-and-grants.md#transport), [03 topology](../design/03-deployment-and-topology.md)

## Context

Brokers must run inside corporate networks, on laptops, in other clouds. Opening inbound ports there is often
impossible and always a security cost. Several brokers per tenant are required (per network, team, region,
person).

## Decision

Brokers open an outbound, mutually authenticated TLS 1.3 connection to the gateway and keep a bidirectional stream
(ConnectRPC bidi streaming over HTTP/2, gRPC-compatible wire). The gateway sends execution requests down the
stream and the broker answers on it. Brokers never listen on a network port. They join with single-use join tokens,
hold their own identity keys, pin the gateway's keys, and are grouped into broker groups to which connections are bound.

## Consequences

- Works through NAT and HTTP CONNECT proxies, with nothing to publish in DNS.
- The gateway must track presence and route to the instance holding a tunnel (internal forwarding, two tunnels per
  broker).
- TLS-inspecting corporate proxies can't carry the tunnel. Interception terminates TLS, so the broker's client
  certificate never reaches the gateway and the pin fails. The tunnel endpoint must be on the proxy's bypass list, and
  the path must keep HTTP/2 end to end.
- ConnectRPC keeps the broker's dependency tree smaller than grpc-go. If bidi streaming through proxies proves
  troublesome, grpc-go is the fallback, with the same wire format.

## Alternatives considered

- **Gateway dials brokers:** needs inbound ports and published addresses.
- **WebSocket with a custom framing:** works, but we would reinvent multiplexing, flow control and schema
  evolution that HTTP/2 + protobuf provide.
- **A message queue in the middle:** another stateful component that sees all traffic.
