package app

import (
	"strings"

	"rsc.io/qr"
)

// qr prints link as a QR code with half-block characters on stderr, for the phone fallback of a browser hand-off.
func (inv *invocation) qr(link string) {
	code, err := qr.Encode(link, qr.L)
	if err != nil {
		return
	}
	var b strings.Builder
	const quiet = 2
	n := code.Size
	black := func(x, y int) bool {
		if x < 0 || y < 0 || x >= n || y >= n {
			return false
		}
		return code.Black(x, y)
	}
	for y := -quiet; y < n+quiet; y += 2 {
		for x := -quiet; x < n+quiet; x++ {
			top, bottom := black(x, y), black(x, y+1)
			switch {
			case top && bottom:
				b.WriteRune(' ')
			case top:
				b.WriteRune('▄')
			case bottom:
				b.WriteRune('▀')
			default:
				b.WriteRune('█')
			}
		}
		b.WriteByte('\n')
	}
	_, _ = inv.env.Stderr.Write([]byte(b.String()))
}
