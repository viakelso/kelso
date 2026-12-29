package streams

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"
	"unicode/utf8"
)

// A minimal WebSocket client (RFC 6455) over a connection the outbound already upgraded: the broker reads text and
// binary messages, answers pings, sends masked frames, and refuses everything a server may not send (masked frames,
// reserved bits without an extension, oversized or fragmented control frames, messages past the size limit,
// invalid UTF-8 in text). Nothing here is ever logged: frames carry service content.

// WebSocket opcodes.
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

var (
	// errFrame is a frame the protocol doesn't allow from a server.
	errFrame = errors.New("streams: invalid websocket frame")
	// errTooLarge is a message over the size limit.
	errTooLarge = errors.New("streams: websocket message too large")
	// errClosed is a close frame from the server (or a closed connection).
	errClosed = errors.New("streams: websocket closed")
)

// wsConn is one client side of a WebSocket. Reads come from one goroutine; writes are serialised.
type wsConn struct {
	rw  io.ReadWriteCloser
	br  *bufio.Reader
	max int
	// onFrame, if set, is called for every frame read (the keepalive's sign of life).
	onFrame func()
	// writeTimeout bounds the write of one whole frame: a peer that hasn't taken it by then loses the connection.
	writeTimeout time.Duration

	wmu    sync.Mutex
	closed bool
}

func newWSConn(rw io.ReadWriteCloser, maxMessage int) *wsConn {
	return &wsConn{rw: rw, br: bufio.NewReaderSize(rw, 4096), max: maxMessage, writeTimeout: ReadTimeout}
}

// readFrame reads one frame's header and payload.
func (c *wsConn) readFrame(budget int) (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err := io.ReadFull(c.br, h[:]); err != nil {
		return false, 0, nil, err
	}
	fin, op = h[0]&0x80 != 0, h[0]&0x0f
	if h[0]&0x70 != 0 || h[1]&0x80 != 0 {
		return false, 0, nil, errFrame // reserved bits (no extension was negotiated), or a masked server frame
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(c.br, b[:]); err != nil {
			return false, 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
		if n < 126 {
			return false, 0, nil, errFrame // not the minimal length encoding
		}
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(c.br, b[:]); err != nil {
			return false, 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
		if n < 1<<16 || n>>63 != 0 {
			return false, 0, nil, errFrame
		}
	}
	control := op&0x8 != 0
	switch {
	case control && (!fin || n > 125):
		return false, 0, nil, errFrame
	case op != opContinuation && op != opText && op != opBinary && op != opClose && op != opPing && op != opPong:
		return false, 0, nil, errFrame
	case !control && n > uint64(max(budget, 0)):
		return false, 0, nil, errTooLarge
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	if c.onFrame != nil {
		c.onFrame()
	}
	return fin, op, payload, nil
}

// next returns the next text or binary message, answering pings on the way. A close frame from the server is
// answered and reported as errClosed.
func (c *wsConn) next() (op byte, msg []byte, err error) {
	var buf []byte
	var first byte
	for {
		fin, fop, payload, err := c.readFrame(c.max - len(buf))
		if err != nil {
			return 0, nil, err
		}
		switch fop {
		case opPing:
			if err := c.write(opPong, payload); err != nil {
				return 0, nil, err
			}
			continue
		case opPong:
			continue
		case opClose:
			_ = c.write(opClose, nil)
			return 0, nil, errClosed
		case opContinuation:
			if first == 0 {
				return 0, nil, errFrame // a continuation without a message
			}
		default:
			if first != 0 {
				return 0, nil, errFrame // a new message inside a fragmented one
			}
			first = fop
		}
		buf = append(buf, payload...)
		if !fin {
			continue
		}
		if first == opText && !utf8.Valid(buf) {
			return 0, nil, errFrame
		}
		return first, buf, nil
	}
}

// write sends one masked frame (client frames are always masked).
func (c *wsConn) write(op byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return errClosed
	}
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|op)
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 1<<16:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n)) //nolint:gosec // G115: n < 1<<16, as RFC 6455 encodes it
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	var key [4]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	hdr = append(hdr, key[:]...)
	frame := make([]byte, len(hdr)+len(payload))
	copy(frame, hdr)
	for i, b := range payload {
		frame[len(hdr)+i] = b ^ key[i%4]
	}
	t := time.AfterFunc(c.writeTimeout, func() { _ = c.rw.Close() })
	defer t.Stop()
	_, err := c.rw.Write(frame)
	return err
}

// writeText sends a text message.
func (c *wsConn) writeText(b []byte) error { return c.write(opText, b) }

// ping sends a ping; the server's pong (or any frame) shows the connection is alive.
func (c *wsConn) ping() error { return c.write(opPing, nil) }

// close closes the connection; it unblocks a pending read or write. (No close frame: the broker only closes a
// stream it gives up on, and a write could block on a peer that stopped reading.)
func (c *wsConn) close() {
	_ = c.rw.Close()
	c.wmu.Lock()
	c.closed = true
	c.wmu.Unlock()
}
