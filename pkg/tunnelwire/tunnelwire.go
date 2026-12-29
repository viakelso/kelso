// Package tunnelwire holds the size rules the gateway and the broker share over the tunnel (06 Transport; tunnel.proto
// Welcome). The gateway has the settings: the largest response body it assembles, and the largest request body and
// request headers it sends. It announces them in Welcome; the broker reads no more than the first from a service and
// refuses a request over the others. Both derive everything else from those values here, so the two sides cannot
// disagree.
package tunnelwire

import "fmt"

const (
	// DefaultMaxResponse is the response-size setting's default: 20 MiB.
	DefaultMaxResponse = 20 << 20
	// MinMaxResponse and MaxMaxResponse bound the setting (1 MiB to 1 GiB).
	MinMaxResponse = 1 << 20
	MaxMaxResponse = 1 << 30
	// LegacyMaxResponse is what a gateway that announces no max_response_body assembles (one before the field).
	LegacyMaxResponse = 16 << 20
)

const (
	// DefaultMaxRequest is the default of the largest request body one execution carries: 10 MiB.
	DefaultMaxRequest = 10 << 20
	// MinMaxRequest and MaxMaxRequest bound that setting (1 MiB to 64 MiB). A broker assembles at most MaxMaxRequest
	// bytes of request bodies at once.
	MinMaxRequest = 1 << 20
	MaxMaxRequest = 64 << 20
	// DefaultMaxHeaders is the default of the largest request headers, names and values together: 64 KiB.
	DefaultMaxHeaders = 64 << 10
	// MinMaxHeaders and MaxMaxHeaders bound that setting (4 KiB to 1 MiB).
	MinMaxHeaders = 4 << 10
	MaxMaxHeaders = 1 << 20
)

// CheckMaxRequest reports whether n is a valid request-size setting.
func CheckMaxRequest(n uint64) error {
	if n < MinMaxRequest || n > MaxMaxRequest {
		return fmt.Errorf("the request size must be from %d MiB to %d MiB", MinMaxRequest>>20, MaxMaxRequest>>20)
	}
	return nil
}

// CheckMaxHeaders reports whether n is a valid request-headers setting.
func CheckMaxHeaders(n uint64) error {
	if n < MinMaxHeaders || n > MaxMaxHeaders {
		return fmt.Errorf("the size of request headers must be from %d KiB to %d KiB", MinMaxHeaders>>10, MaxMaxHeaders>>10)
	}
	return nil
}

// RequestLimits are the request sizes a broker uses for a Welcome's max_request_body and max_request_headers: the
// values themselves, clamped to the settings' bounds.
func RequestLimits(body, headers uint64) (maxBody, maxHeaders uint64) {
	return min(max(body, MinMaxRequest), MaxMaxRequest), min(max(headers, MinMaxHeaders), MaxMaxHeaders)
}

// CheckMaxResponse reports whether n is a valid response-size setting.
func CheckMaxResponse(n uint64) error {
	if n < MinMaxResponse || n > MaxMaxResponse {
		return fmt.Errorf("the response size must be from %d MiB to %d MiB", MinMaxResponse>>20, MaxMaxResponse>>20)
	}
	return nil
}

// Announced is the response size a broker uses for a Welcome.max_response_body: the value itself, or
// LegacyMaxResponse for a gateway that announces none. A value outside the setting's bounds is clamped to them.
func Announced(n uint64) uint64 {
	if n == 0 {
		return LegacyMaxResponse
	}
	return min(max(n, MinMaxResponse), MaxMaxResponse)
}

// SmallBody is the largest body that travels in one ExecBody chunk (64 KiB). Such a body is not counted in the
// window: it is sent within a turn or two, so small answers never wait for large ones.
const SmallBody = 64 << 10

// Window is how many bytes of response bodies may be in transit on one session at once: the announced sizes
// (Counted) of the bodies the broker has begun sending and not finished. Twice the response size lets the largest
// answer travel beside another one as large, while small answers interleave with both.
func Window(maxResponse uint64) uint64 { return 2 * maxResponse }

// Counted is the share of the window a body of size bytes takes: 0 for a small one (SmallBody), else its size.
func Counted(size uint64) uint64 {
	if size <= SmallBody {
		return 0
	}
	return size
}

// Header is the HTTP response header in which the gateway's MCP endpoint names its response size, in bytes, so a
// client (the CLI's MCP shim) bounds what it reads by the gateway's setting instead of a size of its own.
const Header = "Kelso-Max-Response"

// EncodedLimit is the largest HTTP response the gateway's MCP endpoint sends for answers of at most maxResponse
// bytes: a tool result carries the answer twice (structuredContent, and the same JSON again as text), JSON escaping
// can turn a byte into six (\u00XX) and the text form escapes that JSON again, at most doubling it; 1 MiB more
// holds the JSON-RPC envelope.
func EncodedLimit(maxResponse uint64) uint64 { return 18*maxResponse + 1<<20 }
