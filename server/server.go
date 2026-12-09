// Copyright 2018-2020 opcua authors. All rights reserved.
// Use of this source code is governed by a MIT-style license that can be
// found in the LICENSE file.

package server

import (
	"context"
	"crypto/rsa"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/schema"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uacp"
	"github.com/gopcua/opcua/uapolicy"
	"github.com/gopcua/opcua/uasc"
)

//go:generate go run ../cmd/predefined-nodes/main.go

const defaultListenAddr = "opc.tcp://localhost:0"

// Server is a high-level OPC-UA Server
type Server struct {
	url string

	cfg *serverConfig

	mu         sync.Mutex
	status     *ua.ServerStatusDataType
	endpoints  []*ua.EndpointDescription
	namespaces []NameSpace

	l                *uacp.Listener
	closing          bool                    // set by Close; guarded by mu
	pending          map[*uacp.Conn]struct{} // accepted, Hello not yet answered; guarded by mu
	cb               *channelBroker
	sb               *sessionBroker
	sessionsStop     chan struct{}
	sessionsStopOnce sync.Once

	refusals refusalLog

	// requestReceived is when the request the dispatcher is handling was
	// received. A session's idle time counts from it. Only the dispatcher
	// goroutine uses it.
	requestReceived time.Time

	// nextSecureChannelID uint32

	// Service Handlers are methods called to respond to service requests from clients
	// All services should have a method here.
	handlers map[uint16]Handler

	SubscriptionService  *SubscriptionService
	MonitoredItemService *MonitoredItemService
}

type serverConfig struct {
	privateKey     *rsa.PrivateKey
	certificate    []byte
	applicationURI string

	endpoints []string

	applicationName  string
	manufacturerName string
	productName      string
	softwareVersion  string

	enabledSec  []security
	enabledAuth []authMode

	// authenticator decides UserName and Certificate identity tokens; nil
	// rejects them all. clientCertValidator vets application certificates.
	authenticator       Authenticator
	clientCertValidator func(cert []byte) error

	cap                    ServerCapabilities
	responseWriteTimeout   time.Duration
	requestDispatchTimeout time.Duration
	helloTimeout           time.Duration

	// minimumSamplingInterval is the sampling floor, in milliseconds, for every
	// monitored item.
	minimumSamplingInterval float64

	logger Logger
}

var capabilities = ServerCapabilities{
	OperationalLimits: OperationalLimits{
		MaxNodesPerRead: 32,
	},
}

type ServerCapabilities struct {
	OperationalLimits OperationalLimits
}

type OperationalLimits struct {
	MaxNodesPerRead uint32
}

type authMode struct {
	tokenType ua.UserTokenType
}

type security struct {
	secPolicy string
	secMode   ua.MessageSecurityMode
}

// New returns an initialized OPC-UA server.
// Call Start() afterwards to begin listening and serving connections
func New(opts ...Option) *Server {
	cfg := &serverConfig{
		cap:                    capabilities,
		applicationName:        "GOPCUA",               // override with the ServerName option
		manufacturerName:       "The gopcua Team",      // override with the ManufacturerName option
		productName:            "gopcua OPC/UA Server", // override with the ProductName option
		softwareVersion:        "0.0.0-dev",            // override with the SoftwareVersion option
		responseWriteTimeout:   10 * time.Second,
		requestDispatchTimeout: 30 * time.Second,
		helloTimeout:           10 * time.Second,
	}
	for _, opt := range opts {
		opt(cfg)
	}
	url := ""
	if len(cfg.endpoints) != 0 {
		url = cfg.endpoints[0]
	}

	s := &Server{
		url:          url,
		cfg:          cfg,
		cb:           newChannelBroker(cfg.logger, cfg.responseWriteTimeout, cfg.requestDispatchTimeout),
		sb:           newSessionBroker(cfg.logger),
		sessionsStop: make(chan struct{}),
		handlers:     make(map[uint16]Handler),
		namespaces: []NameSpace{
			NewNameSpace("http://opcfoundation.org/UA/"), // ns:0
		},
		status: &ua.ServerStatusDataType{
			StartTime:   time.Now(),
			CurrentTime: time.Now(),
			State:       ua.ServerStateSuspended,
			BuildInfo: &ua.BuildInfo{
				ProductURI:       "https://github.com/gopcua/opcua",
				ManufacturerName: cfg.manufacturerName,
				ProductName:      cfg.productName,
				SoftwareVersion:  "0.0.0-dev",
				BuildNumber:      "",
				BuildDate:        time.Time{},
			},
			SecondsTillShutdown: 0,
			ShutdownReason:      &ua.LocalizedText{},
		},
	}
	s.cb.certValidator = cfg.clientCertValidator

	// init server address space
	//for _, n := range PredefinedNodes() {
	//s.namespaces[0].AddNode(n)
	//}

	// this nodeset is pre-compiled into the binary and contains a known set of nodes
	// so it should *always* work ok.
	var nodes schema.UANodeSet
	xml.Unmarshal(schema.OpcUaNodeSet2, &nodes)

	n0, ok := s.namespaces[0].(*NodeNameSpace)
	n0.srv = s
	if !ok {
		// this should never happen because we just set namespace 0 to be a node namespace
		log.Panic("Namespace 0 is not a node namespace!")
	}
	s.ImportNodeSet(&nodes)

	s.namespaces[0].AddNode(CurrentTimeNode())
	s.namespaces[0].AddNode(NamespacesNode(s))
	for _, n := range ServerStatusNodes(s, s.namespaces[0].Node(ua.NewNumericNodeID(0, id.Server))) {
		s.namespaces[0].AddNode(n)
	}
	for _, n := range ServerCapabilitiesNodes(s) {
		s.namespaces[0].AddNode(n)
	}

	return s
}

func (s *Server) Session(hdr *ua.RequestHeader) *session {
	return s.sb.Session(hdr.AuthenticationToken)
}

func (s *Server) Namespace(id int) (NameSpace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id < len(s.namespaces) {
		return s.namespaces[id], nil
	}
	return nil, fmt.Errorf("namespace %d not found", id)
}

func (s *Server) Namespaces() []NameSpace {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.namespaces
}

func (s *Server) ChangeNotification(n *ua.NodeID) {
	s.MonitoredItemService.ChangeNotification(n)
}

// ChangeNotifications is the batch form of ChangeNotification, for a caller that
// changes many nodes at once and would otherwise pay one lock acquisition each.
func (s *Server) ChangeNotifications(nodes []*ua.NodeID) {
	s.MonitoredItemService.ChangeNotifications(nodes)
}

// for now, the address space of the server is split up into namespaces.
// this means that when we look up a node, we need to ask the specific namespace
// it belongs to for it instead of just a general lookup by ID
//
// the refRoot and refObjects flags can be used to automatically add a reference to the new Namespaces
// root or objects object respectively to the namespace 0
func (s *Server) AddNamespace(ns NameSpace) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx := slices.Index(s.namespaces, ns); idx >= 0 {
		return idx
	}
	ns.SetID(uint16(len(s.namespaces)))
	s.namespaces = append(s.namespaces, ns)

	if ns.ID() == 0 {
		return 0

	}

	return len(s.namespaces) - 1
}

func (s *Server) Endpoints() []*ua.EndpointDescription {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.endpoints)
}

// Status returns the current server status.
func (s *Server) Status() *ua.ServerStatusDataType {
	status := new(ua.ServerStatusDataType)
	s.mu.Lock()
	*status = *s.status
	s.mu.Unlock()
	status.CurrentTime = time.Now()
	return status
}

// URLs returns opc endpoint that the server is listening on.
func (s *Server) URLs() []string {
	return s.cfg.endpoints
}

// Start initializes and starts a Server listening on addr
// If s was not initialized with NewServer(), addr defaults
// to localhost:0 to let the OS select a random port
func (s *Server) Start(ctx context.Context) error {
	var err error

	if len(s.cfg.endpoints) == 0 {
		return fmt.Errorf("cannot start server: no endpoints defined")
	}

	// Register all service handlers
	s.initHandlers()

	if s.url == "" {
		s.url = defaultListenAddr
	}
	s.l, err = uacp.Listen(ctx, s.url, nil)
	if err != nil {
		return err
	}
	log.Printf("Started listening on %v", s.URLs())

	s.initEndpoints()
	s.setServerState(ua.ServerStateRunning)

	if s.cb == nil {
		s.cb = newChannelBroker(s.cfg.logger, s.cfg.responseWriteTimeout, s.cfg.requestDispatchTimeout)
		s.cb.certValidator = s.cfg.clientCertValidator
	}
	// Set before the first connection is accepted; the channels only read it.
	s.cb.enabledSecurity = enabledSecurity(s.Endpoints())

	s.cb.onClosed = func(channel uint32) {
		s.reportExpiredSessions(s.sb.closeUnactivated(channel), "channel_closed_unactivated")
	}
	s.cb.onRegistered = s.sb.channelOpened
	go s.acceptAndRegister(ctx, s.l)
	go s.monitorConnections(ctx)
	go s.monitorSessions(ctx)

	return nil
}

func (s *Server) setServerState(state ua.ServerState) {
	s.mu.Lock()
	s.status.State = state
	s.mu.Unlock()
}

// Close gracefully shuts the server down by closing all open connections,
// and stops listening on all endpoints
func (s *Server) Close() error {
	s.setServerState(ua.ServerStateShutdown)
	s.sessionsStopOnce.Do(func() { close(s.sessionsStop) })

	// Close the listener, preventing new sessions from starting, and the
	// connections whose Hello has not been answered yet.
	s.mu.Lock()
	s.closing = true
	pending := s.pending
	s.pending = nil
	s.mu.Unlock()
	if s.l != nil {
		s.l.Close()
	}
	for c := range pending {
		c.Close()
	}

	// Shut down all secure channels and UACP connections
	err := s.cb.Close()
	s.closeExpiredSessions(s.sb.removeMatching(func(*session) bool { return true }))
	return err
}

func (s *Server) closeExpiredSessions(sessions []*session) {
	for _, sess := range sessions {
		if s.SubscriptionService != nil {
			s.SubscriptionService.deleteSessionSubscriptions(sess)
		}
		abortPublishRequests(sess)
	}
}

// abortPublishRequests answers every Publish request still queued on a
// terminated session with Bad_SessionClosed (Part 4, 5.6.2). Nothing else will
// ever take them off the queue.
func abortPublishRequests(sess *session) {
	for {
		select {
		case pr := <-sess.PublishRequests:
			ctx, cancel := context.WithTimeout(context.Background(), errorNotifyTimeout)
			_ = pr.Channel.SendResponseWithContext(ctx, pr.ID, &ua.ServiceFault{ResponseHeader: responseHeader(requestHandle(pr.Req), ua.StatusBadSessionClosed)})
			cancel()
		default:
			return
		}
	}
}

// reportExpiredSessions logs each session the server closed on its own, with a
// session_expired diagnostic whose close_cause says why: "idle_timeout" for a
// session that had no request accepted within its timeout, and
// "channel_closed_unactivated" for one whose secure channel closed before it
// was activated. A later request with one of their tokens fails its session
// lookup just like a token the server never issued, and this is what tells
// the two apart. Server.Close ends sessions without reporting them.
func (s *Server) reportExpiredSessions(sessions []*session, cause string) {
	for _, sess := range sessions {
		channel := sess.createChannelID
		if sess.activated.Load() {
			channel = sess.channelID.Load()
		}
		emitDiagInfo(s.cfg.logger, diagPayload{
			Event:           "session_expired",
			SecureChannelID: channel,
			SessionID:       sess.ID.String(),
			CloseCause:      cause,
		})
		if s.cfg.logger != nil {
			s.cfg.logger.Info("session expired: id=%s cause=%s channel=%d timeout=%s", sess.ID, cause, channel, sess.cfg.sessionTimeout)
		}
	}
}

func (s *Server) touchSession(sess *session) bool {
	ok, expired := s.sb.touch(sess, s.requestReceived)
	if expired != nil {
		s.reportExpiredSessions([]*session{expired}, "idle_timeout")
		s.closeExpiredSessions([]*session{expired})
	}
	return ok
}

func (s *Server) monitorSessions(ctx context.Context) {
	ticker := time.NewTicker(sessionTimeoutMin)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.sessionsStop:
			return
		case now := <-ticker.C:
			// A request the dispatcher has not finished with may be the one
			// that keeps a session alive, so expire sessions only as of when
			// the oldest such request was received.
			if oldest, ok := s.cb.oldestUnhandled(); ok && oldest.Before(now) {
				now = oldest
			}
			expired := s.sb.expired(now)
			s.reportExpiredSessions(expired, "idle_timeout")
			s.closeExpiredSessions(expired)
		}
	}
}

func (s *Server) acceptAndRegister(ctx context.Context, l *uacp.Listener) {
	var backoff time.Duration
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// AcceptConn returns as soon as TCP accepts. The client's Hello is read
		// in the connection's own goroutine, so what one connection does
		// before or during its Hello never stops the server accepting others.
		c, err := l.AcceptConn()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				// The listener itself was closed. Cannot recover from this.
				if s.cfg.logger != nil {
					s.cfg.logger.Info("listener closed: %s", err)
				}
				return
			}
			// Any other error is about one connection or a passing shortage
			// (such as of file descriptors). Wait a little and carry on.
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff = min(2*backoff, time.Second)
			}
			if s.cfg.logger != nil {
				s.cfg.logger.Error("error accepting connection: %s; retrying in %s", err, backoff)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0

		if !s.trackPending(c) {
			c.Close()
			return
		}
		go s.handshakeAndRegister(ctx, l, c)
	}
}

// trackPending records c as a connection whose Hello has not been handled
// yet, so Close can close it. It reports false if the server is closing.
func (s *Server) trackPending(c *uacp.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	if s.pending == nil {
		s.pending = make(map[*uacp.Conn]struct{})
	}
	s.pending[c] = struct{}{}
	return true
}

// untrackPending removes c from the pending set. It reports false if the
// server is closing, in which case the caller must not register c.
func (s *Server) untrackPending(c *uacp.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, c)
	return !s.closing
}

// handshakeAndRegister answers the client's Hello on c, bounded by the Hello
// timeout, and hands the connection to the channel broker. A failure closes c
// and affects no other connection.
func (s *Server) handshakeAndRegister(ctx context.Context, l *uacp.Listener, c *uacp.Conn) {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	err := l.ServerHandshake(c, s.cfg.helloTimeout)
	stop()
	if !s.untrackPending(c) {
		c.Close()
		return
	}
	if err != nil {
		if s.cfg.logger != nil {
			s.cfg.logger.Warn("connection from %s closed before its Hello was answered: %s", c.RemoteAddr(), err)
		}
		return
	}

	emitDiagInfo(s.cfg.logger, diagPayload{
		Event:      "connection_registered",
		RemoteAddr: c.RemoteAddr().String(),
	})
	if s.cfg.logger != nil {
		s.cfg.logger.Info("registered connection: %s", c.RemoteAddr())
	}
	s.cb.RegisterConn(ctx, c, s.cfg.certificate, s.cfg.privateKey)
}

// monitorConnections reads messages off the secure channel connection and
// sends the message to the service handler
func (s *Server) monitorConnections(ctx context.Context) {
	for ctx.Err() == nil {
		msg := s.cb.ReadMessage(ctx)
		if msg == nil {
			continue // ctx is likely done, ctx.Err will be non-nil
		}
		if msg.Err != nil {
			emitDiagWarn(s.cfg.logger, diagPayload{
				Event:     "monitor_error",
				ErrorText: msg.Err.Error(),
			})
			if s.cfg.logger != nil {
				s.cfg.logger.Error("monitorConnections: Error received: %s\n", msg.Err)
			}
			continue // todo(fs): close SC???
		}
		if resp := msg.Response(); resp != nil {
			if s.cfg.logger != nil {
				s.cfg.logger.Error("monitorConnections: Server received response %T ???", resp)
			}
			continue // todo(fs): close SC???
		}
		if s.cfg.logger != nil {
			s.cfg.logger.Debug("monitorConnections: Received Message: %T", msg.Request())
		}
		s.cb.mu.RLock()
		sc, ok := s.cb.s[msg.SecureChannelID]
		s.cb.mu.RUnlock()
		if !ok {
			// if the secure channel ID is 0, this is probably a open secure channel request.
			if msg.SecureChannelID != 0 {
				emitDiagWarn(s.cfg.logger, diagPayload{
					Event:           "unknown_secure_channel",
					SecureChannelID: msg.SecureChannelID,
				})
				if s.cfg.logger != nil {
					s.cfg.logger.Error("monitorConnections: Unknown SecureChannel: %d", msg.SecureChannelID)
				}
			}
			continue
		}

		// todo: should this be delegated to another goroutine in case handling this hangs?
		s.requestReceived = msg.received
		s.handleService(ctx, sc, msg.RequestID, msg.Request())
	}
}

// initEndpoints builds the endpoint list from the server's configuration
func (s *Server) initEndpoints() {
	var endpoints []*ua.EndpointDescription
	for _, sec := range s.cfg.enabledSec {
		for _, url := range s.cfg.endpoints {
			secLevel := uapolicy.SecurityLevel(sec.secPolicy, sec.secMode)

			ep := &ua.EndpointDescription{
				EndpointURL:   url, // todo: be able to listen on multiple adapters
				SecurityLevel: secLevel,
				Server: &ua.ApplicationDescription{
					ApplicationURI: s.cfg.applicationURI,
					ProductURI:     "urn:github.com:gopcua:server",
					ApplicationName: &ua.LocalizedText{
						EncodingMask: ua.LocalizedTextText,
						Text:         s.cfg.applicationName,
					},
					ApplicationType:     ua.ApplicationTypeServer,
					GatewayServerURI:    "",
					DiscoveryProfileURI: "",
					DiscoveryURLs:       s.URLs(),
				},
				ServerCertificate:   s.cfg.certificate,
				SecurityMode:        sec.secMode,
				SecurityPolicyURI:   sec.secPolicy,
				TransportProfileURI: "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary",
			}

			for _, auth := range s.cfg.enabledAuth {
				for _, authSec := range s.cfg.enabledSec {
					if auth.tokenType == ua.UserTokenTypeAnonymous {
						authSec.secPolicy = "http://opcfoundation.org/UA/SecurityPolicy#None"
					}

					if auth.tokenType != ua.UserTokenTypeAnonymous && authSec.secPolicy == "http://opcfoundation.org/UA/SecurityPolicy#None" {
						continue
					}

					policyID := strings.ToLower(
						strings.TrimPrefix(auth.tokenType.String(), "UserTokenType") +
							"_" +
							strings.TrimPrefix(authSec.secPolicy, "http://opcfoundation.org/UA/SecurityPolicy#"),
					)

					var dup bool
					for _, uit := range ep.UserIdentityTokens {
						if uit.PolicyID == policyID {
							dup = true
							break
						}
					}

					if dup {
						continue
					}
					tok := &ua.UserTokenPolicy{
						PolicyID:          policyID,
						TokenType:         auth.tokenType,
						IssuedTokenType:   "",
						IssuerEndpointURL: "",
						SecurityPolicyURI: authSec.secPolicy,
					}

					ep.UserIdentityTokens = append(ep.UserIdentityTokens, tok)
				}
			}
			endpoints = append(endpoints, ep)
		}
	}

	s.mu.Lock()
	s.endpoints = endpoints
	s.mu.Unlock()
}

// enabledSecurity returns the security profiles of the given endpoints.
func enabledSecurity(endpoints []*ua.EndpointDescription) []uasc.SecurityProfile {
	var profiles []uasc.SecurityProfile
	for _, ep := range endpoints {
		p := uasc.SecurityProfile{PolicyURI: ep.SecurityPolicyURI, Mode: ep.SecurityMode}
		if !slices.Contains(profiles, p) {
			profiles = append(profiles, p)
		}
	}
	return profiles
}

func (s *Server) Node(nid *ua.NodeID) *Node {
	ns := int(nid.Namespace())
	if ns < len(s.namespaces) {
		return s.namespaces[ns].Node(nid)
	}
	return nil
}
