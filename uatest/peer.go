// Copyright 2018-2026 opcua authors. All rights reserved.
// Use of this source code is governed by a MIT-style license that can be
// found in the LICENSE file.

// Package uatest helps tests drive a server one frame at a time, as a peer
// that does not have to follow the protocol.
//
// The client in this module always sends what the specification asks for, so
// a test written with it cannot show what a server does with anything else: a
// frame that lies about its size, a message sent out of turn, a connection
// that says nothing. A Peer is a bare TCP connection with helpers to build
// and read OPC UA TCP frames (Part 6, 7.1), which is enough to write those
// tests in a few lines:
//
//	p := uatest.Dial(t, endpoint)
//	p.WriteFrame("MSGF", make([]byte, 16)) // a message before any Hello
//	p.ExpectError(time.Second)
//	p.ExpectClosed(time.Second)
//
// Every helper fails the test, through t.Fatalf, when the connection does not
// behave as the helper's name says. A Peer belongs to the goroutine running
// its test.
package uatest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uacp"
)

// HeaderLen is the size of the header that starts every frame: a three-letter
// message type, a chunk type and the frame's total size.
const HeaderLen = 8

// Frame returns a frame of the given type around body, with its true size in
// the header. msgType is the message type and the chunk type together, as the
// specification writes them: "HELF", "OPNF", "MSGC".
func Frame(msgType string, body []byte) []byte {
	return FrameWithSize(msgType, uint32(HeaderLen+len(body)), body)
}

// FrameWithSize is Frame with the header's size field set to size, whatever
// the length of body.
func FrameWithSize(msgType string, size uint32, body []byte) []byte {
	if len(msgType) != 4 {
		panic("uatest: a frame type is four characters, such as \"HELF\"")
	}
	b := make([]byte, HeaderLen, HeaderLen+len(body))
	copy(b, msgType)
	binary.LittleEndian.PutUint32(b[4:], size)
	return append(b, body...)
}

// Peer is one TCP connection to a server.
type Peer struct {
	t    testing.TB
	conn net.Conn
	// buf holds what the server has sent and no call has returned yet: the
	// start of a frame whose rest had not arrived when a read timed out.
	buf []byte
	// unframed is set once the server has sent a header that cannot start a
	// frame. Nothing after it can be read as frames.
	unframed error
}

// Dial connects to the host and port of an opc.tcp endpoint URL and sends
// nothing. The connection is closed when the test ends.
func Dial(t testing.TB, endpoint string) *Peer {
	t.Helper()
	addr, err := address(endpoint)
	if err != nil {
		t.Fatalf("uatest: %v", err)
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("uatest: dial %s: %v", addr, err)
	}
	p := &Peer{t: t, conn: conn}
	t.Cleanup(p.Close)
	return p
}

// address returns the host:port of an opc.tcp endpoint URL, with the default
// port when the URL names none.
func address(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("%q is not an endpoint URL: %v", endpoint, err)
	}
	if u.Scheme != "opc.tcp" || u.Hostname() == "" {
		return "", fmt.Errorf("%q is not an endpoint URL: want opc.tcp://host[:port]", endpoint)
	}
	port := u.Port()
	if port == "" {
		port = "4840" // the port registered for opc.tcp
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// Close closes the connection. It may be called more than once.
func (p *Peer) Close() { _ = p.conn.Close() }

// Write sends b as it is. A write the server does not take fails the test,
// which includes a write after the server has closed the connection: check
// for the close with ExpectClosed before sending anything more.
func (p *Peer) Write(b []byte) {
	p.t.Helper()
	_ = p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := p.conn.Write(b); err != nil {
		p.t.Fatalf("uatest: write %d bytes: %v", len(b), err)
	}
}

// WriteFrame sends Frame(msgType, body).
func (p *Peer) WriteFrame(msgType string, body []byte) {
	p.t.Helper()
	p.Write(Frame(msgType, body))
}

// DefaultHello is the Hello that Hello sends: the limits this module's own
// client asks for.
func DefaultHello(endpoint string) *uacp.Hello {
	return &uacp.Hello{
		Version:        0,
		ReceiveBufSize: uacp.DefaultReceiveBufSize,
		SendBufSize:    uacp.DefaultSendBufSize,
		MaxMessageSize: uacp.DefaultMaxMessageSize,
		MaxChunkCount:  uacp.DefaultMaxChunkCount,
		EndpointURL:    endpoint,
	}
}

// WriteHello sends h as a Hello frame.
func (p *Peer) WriteHello(h *uacp.Hello) {
	p.t.Helper()
	body, err := ua.Encode(h)
	if err != nil {
		p.t.Fatalf("uatest: encode Hello: %v", err)
	}
	p.WriteFrame("HELF", body)
}

// Hello completes the handshake as a well-behaved client would and returns
// the server's Acknowledge.
func (p *Peer) Hello(endpoint string) *uacp.Acknowledge {
	p.t.Helper()
	p.WriteHello(DefaultHello(endpoint))
	msgType, body, err := p.ReadFrame(5 * time.Second)
	if err != nil {
		p.t.Fatalf("uatest: no answer to Hello: %v", err)
	}
	if msgType != "ACKF" {
		p.t.Fatalf("uatest: Hello was answered with %s, want ACKF", msgType)
	}
	ack := new(uacp.Acknowledge)
	if _, err := ack.Decode(body); err != nil {
		p.t.Fatalf("uatest: decode Acknowledge: %v", err)
	}
	return ack
}

// ErrNotAFrame is returned by ReadFrame when the server sent eight bytes that
// cannot be a frame header, because the size they give is smaller than a
// header or implausibly large. The connection may well still be open.
var ErrNotAFrame = errors.New("uatest: the server sent a frame with an impossible size")

// ReadFrame reads one frame, waiting up to within for all of it.
//
// It returns io.EOF when the server closed the connection before a frame
// began, and io.ErrUnexpectedEOF when it closed part-way through one. It
// returns an error for which IsTimeout is true when a whole frame did not
// arrive in time; the part that did arrive is kept, and the next call goes on
// from it. It returns ErrNotAFrame, on this call and every later one, when
// what arrived cannot be a frame.
func (p *Peer) ReadFrame(within time.Duration) (msgType string, body []byte, err error) {
	if p.unframed != nil {
		return "", nil, p.unframed
	}
	deadline := time.Now().Add(within)
	if err := p.fill(HeaderLen, deadline); err != nil {
		return "", nil, err
	}
	msgType = string(p.buf[:4])
	size := binary.LittleEndian.Uint32(p.buf[4:])
	if size < HeaderLen || size > 64<<20 {
		p.unframed = ErrNotAFrame
		return msgType, nil, p.unframed
	}
	if err := p.fill(int(size), deadline); err != nil {
		return msgType, nil, err
	}
	body = append([]byte(nil), p.buf[HeaderLen:size]...)
	p.buf = p.buf[size:]
	return msgType, body, nil
}

// fill reads until buf holds n bytes.
func (p *Peer) fill(n int, deadline time.Time) error {
	for len(p.buf) < n {
		if err := p.read(deadline); err != nil {
			if err == io.EOF && len(p.buf) > 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// read appends whatever arrives next to buf. Its error is an error for which
// IsTimeout is true when nothing arrived by the deadline; net.ErrClosed,
// wrapped, when this side had closed the connection; and io.EOF for anything
// else, which is the server closing it, cleanly or with a reset. How a reset
// is reported differs between platforms, so it is not matched by name.
func (p *Peer) read(deadline time.Time) error {
	_ = p.conn.SetReadDeadline(deadline)
	chunk := make([]byte, 4096)
	n, err := p.conn.Read(chunk)
	p.buf = append(p.buf, chunk[:n]...)
	switch {
	case n > 0, err == nil:
		// What arrived is reported first. An error that came with it is
		// still there for the next read.
		return nil
	case IsTimeout(err), errors.Is(err, net.ErrClosed):
		return err
	}
	return io.EOF
}

// IsTimeout reports whether err, from ReadFrame, means that a whole frame did
// not arrive in time. The connection was still open then.
func IsTimeout(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }

// ExpectError reads the next frame, which must be an Error frame, and returns
// it.
func (p *Peer) ExpectError(within time.Duration) *uacp.Error {
	p.t.Helper()
	msgType, body, err := p.ReadFrame(within)
	if err != nil {
		p.t.Fatalf("uatest: want an Error frame, got %v", describe(err))
	}
	if msgType != "ERRF" {
		p.t.Fatalf("uatest: want an Error frame, got %s", msgType)
	}
	e := new(uacp.Error)
	if _, err := e.Decode(body); err != nil {
		p.t.Fatalf("uatest: decode Error frame: %v", err)
	}
	return e
}

// ExpectClosed waits for the server to close the connection, reading and
// discarding anything it sends first, frames or not. Only the server's own
// close counts: the test fails if the connection is still open after within,
// and if this side closed it.
func (p *Peer) ExpectClosed(within time.Duration) {
	p.t.Helper()
	deadline := time.Now().Add(within)
	for {
		p.buf = p.buf[:0]
		err := p.read(deadline)
		switch {
		case err == nil:
			continue
		case err == io.EOF:
			return
		case IsTimeout(err):
			p.t.Fatalf("uatest: the server kept the connection open for %s", within)
		default:
			p.t.Fatalf("uatest: could not tell whether the server closed the connection: %v", err)
		}
		return
	}
}

// ExpectOpenFor checks that the server neither closes the connection nor
// sends anything for d, not even part of a frame.
func (p *Peer) ExpectOpenFor(d time.Duration) {
	p.t.Helper()
	if d <= 0 {
		// A read whose deadline has passed reports a timeout without
		// looking, which would pass on any connection.
		p.t.Fatalf("uatest: ExpectOpenFor(%s) watches for no time at all", d)
		return
	}
	deadline := time.Now().Add(d)
	for {
		if len(p.buf) > 0 {
			p.t.Fatalf("uatest: the server sent %d bytes (% x); want silence for %s", len(p.buf), head(p.buf), d)
			return
		}
		err := p.read(deadline)
		switch {
		case err == nil:
			continue
		case IsTimeout(err):
			return
		case err == io.EOF:
			p.t.Fatalf("uatest: the server closed the connection within %s", d)
		default:
			p.t.Fatalf("uatest: could not watch the connection for %s: %v", d, err)
		}
		return
	}
}

// head returns the first few bytes of b, for a message.
func head(b []byte) []byte {
	if len(b) > 16 {
		return b[:16]
	}
	return b
}

func describe(err error) string {
	switch {
	case IsTimeout(err):
		return "nothing in time"
	case errors.Is(err, io.EOF):
		return "a closed connection"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "a connection closed part-way through a frame"
	}
	return err.Error()
}
