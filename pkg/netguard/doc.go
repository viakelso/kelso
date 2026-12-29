// Package netguard keeps outbound requests where they belong (06 Outbound, 06 Verification order steps 10–11).
//
// It has three parts, all standard library only so the broker may import it (17 Module boundaries):
//
//   - URL and path hygiene. ParseURL accepts one strict, normalised form of an absolute https URL and refuses
//     everything a server could read differently from us: userinfo, fragments, backslashes, path parameters
//     (";"), empty segments, the dot segments "." and "..", encoded slashes and backslashes, NUL and control
//     characters, malformed escapes, double-encoded escapes ("%252e"), non-ASCII bytes and ambiguous host
//     spellings. Every path segment must be spelled exactly as url.PathEscape spells its decoded value, so every
//     accepted URL has one spelling. The normalised Target.String is the url input of the request hash (06
//     Request hash): lower-case host, default port removed, no fragment.
//   - Presigned paths (25 Presigned paths). A presigned storage URL is signed over its exact path bytes and may
//     escape what ParseURL wants literal ("%2B" for "+", lower-case hex). ParseSignedURL accepts any valid
//     percent-encoding of a segment whose decoded value passes the same rules (no dot segments, no encoded "/", "\",
//     ";" or control characters, no double encoding, valid UTF-8) and returns the canonical Target: Path in
//     ParseURL's one spelling, so every Target keeps that invariant, with the path as given in Target.SendPath.
//     Every check (fences, file hosts, routes, the credential rule) uses Path; only the request line (SendURL) uses
//     SendPath. The broker takes such a path only for a file step's first hop on a query: signed file route and for
//     a redirect to a declared file host.
//   - Address classification (SSRF guard). Every IP address is Public, Private or Forbidden. Forbidden addresses
//     (link-local, cloud metadata, unspecified, multicast, reserved, documentation, the remaining IANA
//     special-purpose ranges) are never connected to.
//     Private addresses (loopback, RFC 1918, CGNAT, ULA, site-local, benchmarking, local-use NAT64) only when the
//     caller allows the host. An IPv6 address that carries an IPv4 address (IPv4-mapped, IPv4-translated,
//     IPv4-compatible, NAT64, 6to4, Teredo) is also checked as that IPv4 address.
//   - A Dialer that resolves a host once, checks every address it got, and connects only to a checked address
//     (resolver pinning: a second DNS answer can't move the connection). The default dial function checks the
//     address again at connect time.
//   - NewTransport and RedirectPolicy, which wire the Dialer into net/http safely.
//
// The dial check is only sound when nothing sits between it and the upstream, and when redirects are checked too:
//
//   - the http.Transport must not use a proxy. A clone of http.DefaultTransport uses ProxyFromEnvironment, and with
//     HTTPS_PROXY set the Dialer would only ever check the proxy's address. NewTransport sets Proxy to nil;
//   - the http.Client must re-check every redirect against the fence (06 step 11): the dial check alone lets a
//     redirect reach any public host. RedirectPolicy refuses cross-origin redirects and runs the caller's fence
//     check on same-origin ones;
//   - NAT64 with a network-specific prefix hides the IPv4 address from EmbeddedIPv4; list such prefixes in
//     Dialer.ExtraForbidden.
//
// Errors never contain the query string of a URL: query parameters may carry injected credentials.
package netguard
