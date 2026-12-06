package uasc

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uacp"
	"github.com/stretchr/testify/require"
)

// fakeRespConn is a net.Conn-like double for the response write path. Each
// operation can be made to fail independently.
type fakeRespConn struct {
	mu          sync.Mutex
	writeErr    error
	shortWrite  bool
	firstDLErr  error // returned for a non-zero deadline
	clearDLErr  error // returned for the zero deadline
	written     int
	closed      bool
	deadlineLog []time.Time
}

func (f *fakeRespConn) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	n := len(b)
	if f.shortWrite {
		n--
	}
	f.written += n
	return n, nil
}

func (f *fakeRespConn) SetWriteDeadline(t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadlineLog = append(f.deadlineLog, t)
	if t.IsZero() {
		return f.clearDLErr
	}
	return f.firstDLErr
}

func (f *fakeRespConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

type eventLogger struct {
	mu     sync.Mutex
	events []string // "level: message"
}

func (l *eventLogger) rec(level, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, level+": "+msg)
}
func (l *eventLogger) Debug(msg string, _ ...any) { l.rec("debug", msg) }
func (l *eventLogger) Error(msg string, _ ...any) { l.rec("error", msg) }
func (l *eventLogger) Info(msg string, _ ...any)  { l.rec("info", msg) }
func (l *eventLogger) Warn(msg string, _ ...any)  { l.rec("warn", msg) }

func (l *eventLogger) has(event string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.events {
		if strings.Contains(e, `"event":"`+event+`"`) {
			return true
		}
	}
	return false
}

// sendWithFake runs sendResponseLocked over a small response with fake as the
// response transport.
func sendWithFake(t *testing.T, fake *fakeRespConn) (*eventLogger, error) {
	t.Helper()
	serverTCP, clientTCP := newTestTCPConnPair(t)
	t.Cleanup(func() { serverTCP.Close(); clientTCP.Close() })

	uacpConn, err := uacp.NewConn(serverTCP, &uacp.Acknowledge{
		ReceiveBufSize: 64 * 1024,
		SendBufSize:    64 * 1024,
		MaxMessageSize: 2 * 1024 * 1024,
		MaxChunkCount:  512,
	})
	require.NoError(t, err)

	log := &eventLogger{}
	s := &SecureChannel{
		c:        uacpConn,
		respConn: fake,
		cfg: &Config{
			SecurityPolicyURI:    ua.SecurityPolicyURINone,
			SecurityMode:         ua.MessageSecurityModeNone,
			RequestTimeout:       time.Second,
			ResponseWriteTimeout: time.Second, // makes writeResponse set and clear a deadline
			Logger:               log,
		},
		instances: make(map[uint32][]*channelInstance),
	}
	instance := newChannelInstance(s)
	instance.state = channelActive
	instance.secureChannelID = 1
	instance.securityTokenID = 1
	instance.maxBodySize = 64 * 1024
	s.activeInstance = instance

	resp := &ua.ReadResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      1,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
	}
	instance.Lock()
	defer instance.Unlock()
	return log, s.sendResponseLocked(context.Background(), instance, 1, resp)
}

// The client already read the whole answer and hung up: the write completed in
// full, only clearing the deadline on the closed connection fails. That is a
// delivered response, not a send failure.
func TestSendResponseDeadlineClearFailureAfterFullWriteIsSuccess(t *testing.T) {
	fake := &fakeRespConn{clearDLErr: net.ErrClosed}
	log, err := sendWithFake(t, fake)

	require.NoError(t, err)
	require.Greater(t, fake.written, 0)
	require.True(t, log.has("response_send_end"), "events: %v", log.events)
	require.False(t, log.has("response_send_failure"), "events: %v", log.events)
	require.False(t, log.has("response_send_timeout"), "events: %v", log.events)
	require.True(t, fake.closed, "connection must still be closed when the deadline cannot be cleared")
}

func TestWriteResponseDeadlineClearFailureReturnsFullCount(t *testing.T) {
	fake := &fakeRespConn{clearDLErr: net.ErrClosed}
	sc := &SecureChannel{respConn: fake, cfg: &Config{ResponseWriteTimeout: time.Second}}

	n, timedOut, err := sc.writeResponse(context.Background(), []byte("payload"))
	require.NoError(t, err)
	require.False(t, timedOut)
	require.Equal(t, len("payload"), n)
	require.True(t, fake.closed)
}

func TestSendResponseWriteFailureIsStillFailure(t *testing.T) {
	fake := &fakeRespConn{writeErr: net.ErrClosed}
	log, err := sendWithFake(t, fake)

	require.Error(t, err)
	require.True(t, errors.Is(err, net.ErrClosed))
	require.True(t, log.has("response_send_failure"), "events: %v", log.events)
	require.False(t, log.has("response_send_end"), "events: %v", log.events)
	require.True(t, fake.closed)
}

func TestSendResponseFirstDeadlineFailureIsStillFailure(t *testing.T) {
	fake := &fakeRespConn{firstDLErr: net.ErrClosed}
	log, err := sendWithFake(t, fake)

	require.Error(t, err)
	require.True(t, log.has("response_send_failure"), "events: %v", log.events)
	require.False(t, log.has("response_send_end"), "events: %v", log.events)
	require.Equal(t, 0, fake.written, "nothing may be written when the deadline cannot be set")
	require.True(t, fake.closed)
}

func TestSendResponseShortWriteIsStillFailure(t *testing.T) {
	fake := &fakeRespConn{shortWrite: true}
	log, err := sendWithFake(t, fake)

	require.Error(t, err)
	require.Contains(t, err.Error(), "incomplete response sent")
	require.True(t, log.has("response_send_failure"), "events: %v", log.events)
	require.False(t, log.has("response_send_end"), "events: %v", log.events)
	require.True(t, fake.closed)
}
