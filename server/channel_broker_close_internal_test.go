package server

import (
	"context"
	"testing"
	"time"

	"github.com/gopcua/opcua/uacp"
)

// A broker can be closed while a connection is still being registered with
// it. The registration and the close must agree on which of them came first.
// They used not to: a connection could be registered just after the close had
// gone through the channels it knew of, and the race detector reported the
// two as a data race.
func TestCloseWhileAConnectionIsBeingRegistered(t *testing.T) {
	ctx := context.Background()
	l, err := uacp.Listen(ctx, "opc.tcp://127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	endpoint := "opc.tcp://" + l.Addr().String()

	for i := range 200 {
		cb := newChannelBroker(nil, time.Second, 0)

		accepted := make(chan *uacp.Conn, 1)
		go func() {
			c, err := l.Accept(ctx)
			if err != nil {
				t.Errorf("accept: %v", err)
			}
			accepted <- c
		}()
		client, err := uacp.Dial(ctx, endpoint)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		conn := <-accepted
		if conn == nil {
			t.FailNow()
		}

		registered := make(chan struct{})
		go func() {
			defer close(registered)
			_ = cb.RegisterConn(ctx, conn, nil, nil)
		}()
		// The client goes away as the broker closes. A connection that was
		// registered in time then ends either way, and one that arrives
		// while the close is under way is what this test is about.
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			_ = cb.Close()
		}()
		client.Close()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: the close was still waiting after its only client had gone", i)
		}
		select {
		case <-registered:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: the connection's goroutine outlived both the broker's close and its client", i)
		}
	}
}

// loopback returns the server side of a new connection, and its client side.
func loopback(t *testing.T, ctx context.Context) (server, client *uacp.Conn) {
	t.Helper()
	l, err := uacp.Listen(ctx, "opc.tcp://127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	accepted := make(chan *uacp.Conn, 1)
	go func() {
		c, err := l.Accept(ctx)
		if err != nil {
			t.Errorf("accept: %v", err)
		}
		accepted <- c
	}()
	client, err = uacp.Dial(ctx, "opc.tcp://"+l.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	if server = <-accepted; server == nil {
		t.FailNow()
	}
	return server, client
}

// A closed broker registers nothing, and one that is opened again does. That
// holds however the close ended: one that gave up waiting for a channel must
// not leave the broker shut once its server is started again.
func TestAClosedBrokerRegistersNothingUntilItIsOpenedAgain(t *testing.T) {
	ctx := context.Background()
	cb := newChannelBroker(nil, time.Second, 0)
	if err := cb.Close(); err != nil {
		t.Fatal(err)
	}

	late, _ := loopback(t, ctx)
	refused := make(chan struct{})
	go func() {
		defer close(refused)
		_ = cb.RegisterConn(ctx, late, nil, nil)
	}()
	select {
	case <-refused:
	case <-time.After(5 * time.Second):
		t.Fatal("a connection that arrived after the close was kept")
	}
	if n := channelCount(cb); n != 0 {
		t.Fatalf("a closed broker holds %d channels", n)
	}

	cb.open()
	conn, client := loopback(t, ctx)
	registered := make(chan struct{})
	go func() {
		defer close(registered)
		_ = cb.RegisterConn(ctx, conn, nil, nil)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for channelCount(cb) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("a broker that was opened again did not register a connection")
		}
		time.Sleep(5 * time.Millisecond)
	}
	client.Close()
	select {
	case <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection's goroutine outlived its client")
	}
}
