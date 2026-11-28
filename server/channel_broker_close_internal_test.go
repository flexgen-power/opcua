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
