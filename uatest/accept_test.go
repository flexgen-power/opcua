package uatest_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/server"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uacp"
)

// startAcceptTestServer starts a server on a free loopback port with security
// None and anonymous logins, and closes it when the test ends.
func startAcceptTestServer(t *testing.T, opts ...server.Option) (endpoint string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	opts = append([]server.Option{
		server.EndPoint("localhost", port),
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	}, opts...)
	s := server.New(opts...)
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return fmt.Sprintf("opc.tcp://localhost:%d", port)
}

func hostPort(endpoint string) string { return strings.TrimPrefix(endpoint, "opc.tcp://") }

// helloFrame returns a complete Hello message for endpoint.
func helloFrame(t *testing.T, endpoint string) []byte {
	t.Helper()
	body, err := ua.Encode(&uacp.Hello{
		ReceiveBufSize: uacp.DefaultReceiveBufSize,
		SendBufSize:    uacp.DefaultSendBufSize,
		MaxMessageSize: uacp.DefaultMaxMessageSize,
		MaxChunkCount:  uacp.DefaultMaxChunkCount,
		EndpointURL:    endpoint,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &uacp.Header{MessageType: "HEL", ChunkType: 'F', MessageSize: uint32(8 + len(body))}
	hdr, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

// helloWithin sends a Hello on a new connection and returns the type of the
// first message the server answers with.
func helloWithin(t *testing.T, endpoint string, within time.Duration) (string, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", hostPort(endpoint), within)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write(helloFrame(t, endpoint)); err != nil {
		return "", err
	}
	_ = conn.SetReadDeadline(time.Now().Add(within))
	// A TCP read can return part of the header; read all of it.
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", err
	}
	return string(hdr[:4]), nil
}

// readServerState connects a full client, opens a session and reads the
// server's state.
func readServerState(t *testing.T, endpoint string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := opcua.NewClient(endpoint, opcua.SecurityMode(ua.MessageSecurityModeNone), opcua.AutoReconnect(false))
	if err != nil {
		return err
	}
	if err := c.Connect(ctx); err != nil {
		return err
	}
	defer c.Close(ctx)
	resp, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{
		NodeID:      ua.NewNumericNodeID(0, id.Server_ServerStatus_State),
		AttributeID: ua.AttributeIDValue,
	}}})
	if err != nil {
		return err
	}
	if len(resp.Results) != 1 || resp.Results[0].Status != ua.StatusOK {
		return fmt.Errorf("read: %+v", resp.Results)
	}
	return nil
}

// resetAfter connects, writes prefix and closes the connection with a reset.
func resetAfter(t *testing.T, endpoint string, prefix []byte) {
	t.Helper()
	conn, err := net.Dial("tcp", hostPort(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	if len(prefix) > 0 {
		if _, err := conn.Write(prefix); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond) // let the server start reading it
	}
	_ = conn.(*net.TCPConn).SetLinger(0) // close with a reset
	conn.Close()
	time.Sleep(200 * time.Millisecond)
}

func requireServerStillAccepts(t *testing.T, endpoint string) {
	t.Helper()
	for i := 1; i <= 3; i++ {
		got, err := helloWithin(t, endpoint, 5*time.Second)
		t.Logf("client %d after the reset: %q, %v", i, got, err)
		if err != nil || got != "ACKF" {
			t.Errorf("client %d after the reset got no Acknowledge", i)
		}
	}
	if err := readServerState(t, endpoint); err != nil {
		t.Errorf("a client after the reset could not read a value: %v", err)
	}
}

// One client that resets its connection before sending a Hello. Does the
// server still answer the next client?
func TestServerSurvivesAResetBeforeHello(t *testing.T) {
	endpoint := startAcceptTestServer(t)
	if got, err := helloWithin(t, endpoint, 5*time.Second); err != nil || got != "ACKF" {
		t.Fatalf("before: %q, %v", got, err)
	}
	resetAfter(t, endpoint, nil)
	requireServerStillAccepts(t, endpoint)
}

// One client that resets its connection part-way through its Hello.
func TestServerSurvivesAResetPartWayThroughHello(t *testing.T) {
	endpoint := startAcceptTestServer(t)
	if got, err := helloWithin(t, endpoint, 5*time.Second); err != nil || got != "ACKF" {
		t.Fatalf("before: %q, %v", got, err)
	}
	hel := helloFrame(t, endpoint)
	resetAfter(t, endpoint, hel[:len(hel)/2])
	requireServerStillAccepts(t, endpoint)
}

// One client that connects and says nothing. Can a second client connect
// while the first is still there, and does the server drop the silent one?
func TestASilentClientDoesNotBlockTheNext(t *testing.T) {
	// The Hello timeout is longer than the second client's deadline, so its
	// Acknowledge must arrive while the silent client's handshake is still
	// pending: a server that handled handshakes one at a time would fail.
	endpoint := startAcceptTestServer(t, server.HelloTimeout(8*time.Second))
	silent, err := net.Dial("tcp", hostPort(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	time.Sleep(200 * time.Millisecond)

	got, err := helloWithin(t, endpoint, 3*time.Second)
	t.Logf("second client while the first is silent: %q, %v", got, err)
	if err != nil || got != "ACKF" {
		t.Error("a silent client kept a second client from connecting")
	}
	if err := readServerState(t, endpoint); err != nil {
		t.Errorf("a client while the first is silent could not read a value: %v", err)
	}

	// The server should give up on the silent client by itself.
	start := time.Now()
	_ = silent.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, rerr := silent.Read(make([]byte, 64))
	t.Logf("the silent client's connection after %s: %v", time.Since(start).Round(time.Millisecond), rerr)
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		t.Error("the server kept a connection that never sent a Hello open past its Hello timeout")
	}
}
