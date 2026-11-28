// Copyright 2018-2026 opcua authors. All rights reserved.
// Use of this source code is governed by a MIT-style license that can be
// found in the LICENSE file.

package uatest_test

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gopcua/opcua/uatest"
)

// The tests in peer_test.go run a Peer against a server that behaves, so they
// only ever take the passing branch of each helper. These run it against a
// scripted server that does not, to show that a helper fails when the thing
// in its name did not happen.

// scripted listens on a free port, runs script on the first connection and
// returns an endpoint URL for it. The connection is closed when script
// returns, and at the end of the test.
func scripted(t *testing.T, script func(net.Conn)) (endpoint string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		t.Cleanup(func() { conn.Close() })
		script(conn)
		conn.Close()
	}()
	return "opc.tcp://" + l.Addr().String()
}

// hold keeps the connection open until the test ends.
func hold(t *testing.T) func() {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	return func() { <-done }
}

// failing is a testing.TB that records a Fatalf and stops the helper that
// called it, without failing the real test.
type failing struct {
	testing.TB
	message string
}

type stopped struct{}

func (f *failing) Helper() {}
func (f *failing) Fatalf(format string, args ...any) {
	f.message = fmt.Sprintf(format, args...)
	panic(stopped{})
}

// failure runs use with a Peer whose failures are recorded, and returns the
// message of the failure, or "" if use ran to its end.
func failure(t *testing.T, endpoint string, use func(p *uatest.Peer)) (message string) {
	t.Helper()
	f := &failing{TB: t}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(stopped); !ok {
				panic(r)
			}
			message = f.message
		}
	}()
	use(uatest.Dial(f, endpoint))
	return ""
}

func wantFailure(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("the helper reported %q; want a failure containing %q", got, want)
	}
}

func TestExpectClosedNeedsTheServerToClose(t *testing.T) {
	const wait = 300 * time.Millisecond

	t.Run("a silent open connection", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(net.Conn) { wait4() })
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectClosed(wait) })
		wantFailure(t, got, "kept the connection open")
	})
	t.Run("bytes that are not a frame, on an open connection", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(c net.Conn) {
			c.Write(uatest.FrameWithSize("ERRF", 4, nil))
			wait4()
		})
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectClosed(wait) })
		wantFailure(t, got, "kept the connection open")
	})
	t.Run("a connection this side closed", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(net.Conn) { wait4() })
		got := failure(t, endpoint, func(p *uatest.Peer) {
			p.Close()
			p.ExpectClosed(wait)
		})
		wantFailure(t, got, "could not tell whether the server closed")
	})
	t.Run("bytes that are not a frame, then a close", func(t *testing.T) {
		endpoint := scripted(t, func(c net.Conn) { c.Write(uatest.FrameWithSize("ERRF", 4, nil)) })
		if got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectClosed(5 * time.Second) }); got != "" {
			t.Fatalf("the server closed the connection and the helper reported %q", got)
		}
	})
}

func TestExpectOpenForNeedsSilence(t *testing.T) {
	const wait = 300 * time.Millisecond

	t.Run("silence", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(net.Conn) { wait4() })
		if got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectOpenFor(wait) }); got != "" {
			t.Fatalf("the server said nothing and the helper reported %q", got)
		}
	})
	t.Run("a frame", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(c net.Conn) {
			c.Write(uatest.Frame("ERRF", make([]byte, 8)))
			wait4()
		})
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectOpenFor(wait) })
		wantFailure(t, got, "the server sent 16 bytes")
	})
	t.Run("part of a frame", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(c net.Conn) {
			c.Write([]byte("ERRF\x10"))
			wait4()
		})
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectOpenFor(wait) })
		wantFailure(t, got, "the server sent 5 bytes")
	})
	t.Run("part of a frame left by an earlier read", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(c net.Conn) {
			c.Write([]byte("ERRF\x10"))
			wait4()
		})
		got := failure(t, endpoint, func(p *uatest.Peer) {
			if _, _, err := p.ReadFrame(wait); !uatest.IsTimeout(err) {
				t.Errorf("ReadFrame of five bytes returned %v, want a timeout", err)
			}
			p.ExpectOpenFor(wait)
		})
		wantFailure(t, got, "the server sent 5 bytes")
	})
	t.Run("a close", func(t *testing.T) {
		endpoint := scripted(t, func(net.Conn) {})
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectOpenFor(5 * time.Second) })
		wantFailure(t, got, "the server closed the connection")
	})
	t.Run("no time to watch for", func(t *testing.T) {
		endpoint := scripted(t, func(net.Conn) {})
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectOpenFor(0) })
		wantFailure(t, got, "watches for no time at all")
	})
}

func TestExpectErrorNeedsAnErrorFrame(t *testing.T) {
	t.Run("another frame", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(c net.Conn) {
			c.Write(uatest.Frame("ACKF", make([]byte, 20)))
			wait4()
		})
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectError(5 * time.Second) })
		wantFailure(t, got, "want an Error frame, got ACKF")
	})
	t.Run("nothing", func(t *testing.T) {
		wait4 := hold(t)
		endpoint := scripted(t, func(net.Conn) { wait4() })
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectError(300 * time.Millisecond) })
		wantFailure(t, got, "nothing in time")
	})
	t.Run("a close", func(t *testing.T) {
		endpoint := scripted(t, func(net.Conn) {})
		got := failure(t, endpoint, func(p *uatest.Peer) { p.ExpectError(5 * time.Second) })
		wantFailure(t, got, "a closed connection")
	})
}

// A frame that arrives in pieces is one frame, however the reads time out
// around it, and the frame after it is still read from its first byte.
func TestReadFrameKeepsWhatArrivedBeforeATimeout(t *testing.T) {
	ack := uatest.Frame("ACKF", make([]byte, 20))
	second := make(chan struct{})
	wait4 := hold(t)
	endpoint := scripted(t, func(c net.Conn) {
		c.Write(ack[:10])
		<-second
		c.Write(ack[10:])
		c.Write(uatest.Frame("ERRF", make([]byte, 8)))
		wait4()
	})
	p := uatest.Dial(t, endpoint)
	if _, _, err := p.ReadFrame(300 * time.Millisecond); !uatest.IsTimeout(err) {
		t.Fatalf("half a frame: got %v, want a timeout", err)
	}
	close(second)
	msgType, body, err := p.ReadFrame(5 * time.Second)
	if err != nil || msgType != "ACKF" || len(body) != 20 {
		t.Fatalf("after the rest arrived: got %q, %d bytes, %v; want ACKF and 20 bytes", msgType, len(body), err)
	}
	if msgType, _, err := p.ReadFrame(5 * time.Second); err != nil || msgType != "ERRF" {
		t.Fatalf("the next frame: got %q, %v; want ERRF", msgType, err)
	}
}

func TestReadFrameTellsHowTheConnectionEnded(t *testing.T) {
	t.Run("before a frame", func(t *testing.T) {
		p := uatest.Dial(t, scripted(t, func(net.Conn) {}))
		if _, _, err := p.ReadFrame(5 * time.Second); err != io.EOF {
			t.Fatalf("got %v, want io.EOF", err)
		}
	})
	t.Run("part-way through a frame", func(t *testing.T) {
		p := uatest.Dial(t, scripted(t, func(c net.Conn) { c.Write(uatest.FrameWithSize("ERRF", 17, make([]byte, 8))) }))
		if _, _, err := p.ReadFrame(5 * time.Second); err != io.ErrUnexpectedEOF {
			t.Fatalf("got %v, want io.ErrUnexpectedEOF", err)
		}
	})
	t.Run("bytes that are not a frame", func(t *testing.T) {
		wait4 := hold(t)
		p := uatest.Dial(t, scripted(t, func(c net.Conn) {
			c.Write(uatest.FrameWithSize("ERRF", 4, nil))
			wait4()
		}))
		for range 2 {
			if _, _, err := p.ReadFrame(5 * time.Second); !errors.Is(err, uatest.ErrNotAFrame) {
				t.Fatalf("got %v, want ErrNotAFrame, on this read and the next", err)
			}
		}
	})
}

func TestDialRefusesWhatIsNotAnEndpointURL(t *testing.T) {
	for _, endpoint := range []string{"localhost:4840", "http://localhost:4840", "opc.tcp://", "opc.tcp://%zz"} {
		got := failure(t, endpoint, func(*uatest.Peer) {})
		wantFailure(t, got, "is not an endpoint URL")
	}
}
