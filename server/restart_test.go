// Copyright 2018-2026 opcua authors. All rights reserved.
// Use of this source code is governed by a MIT-style license that can be
// found in the LICENSE file.

package server_test

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gopcua/opcua/server"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uatest"
)

// A server that is closed while a client is connected, and then started
// again, serves new clients. The close in this test waits out its full
// timeout, because the client has opened no secure channel for it to close.
func TestAServerStartedAgainAfterCloseServesClients(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	endpoint := fmt.Sprintf("opc.tcp://localhost:%d", port)

	s := server.New(
		server.EndPoint("localhost", port),
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	ctx := context.Background()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	connected := uatest.Dial(t, endpoint)
	connected.Hello(endpoint)
	connected.ExpectOpenFor(200 * time.Millisecond)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The first close counted this connection; the restarted server starts a
	// new count, so it would not wait for it. Close it so it does not leak.
	connected.Close()

	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	// An Acknowledge alone would not show it: the server answers the Hello
	// before it decides whether to keep the connection.
	p := uatest.Dial(t, endpoint)
	p.Hello(endpoint)
	p.ExpectOpenFor(time.Second)
}
