// Copyright 2018-2019 opcua authors. All rights reserved.
// Use of this source code is governed by a MIT-style license that can be
// found in the LICENSE file.

package server

import (
	"context"
	"errors"
	"fmt"
	rdebug "runtime/debug"
	"time"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uasc"
)

type Handler func(*uasc.SecureChannel, ua.Request, uint32) (ua.Response, error)

func (s *Server) initHandlers() {
	// s.registerHandlerFunc(id.ServiceFault_Encoding_DefaultBinary, handleServiceFault)

	discovery := &DiscoveryService{s}
	s.RegisterHandler(id.FindServersRequest_Encoding_DefaultBinary, discovery.FindServers)
	s.RegisterHandler(id.FindServersOnNetworkRequest_Encoding_DefaultBinary, discovery.FindServersOnNetwork)
	s.RegisterHandler(id.GetEndpointsRequest_Encoding_DefaultBinary, discovery.GetEndpoints)
	s.RegisterHandler(id.RegisterServerRequest_Encoding_DefaultBinary, discovery.RegisterServer)
	s.RegisterHandler(id.RegisterServer2Request_Encoding_DefaultBinary, discovery.RegisterServer2)

	// SecureChannel service (handled in the uasc stack)
	// s.registerHandlerFunc(id.OpenSecureChannelRequest_Encoding_DefaultBinary, handleOpenSecureChannel)
	// s.registerHandlerFunc(id.CloseSecureChannelRequest_Encoding_DefaultBinary, handleCloseSecureChannel)

	session := &SessionService{s}
	s.RegisterHandler(id.CreateSessionRequest_Encoding_DefaultBinary, session.CreateSession)
	s.RegisterHandler(id.ActivateSessionRequest_Encoding_DefaultBinary, session.ActivateSession)
	s.RegisterHandler(id.CloseSessionRequest_Encoding_DefaultBinary, session.CloseSession)
	s.RegisterHandler(id.CancelRequest_Encoding_DefaultBinary, session.Cancel)

	node := &NodeManagementService{s}
	s.RegisterHandler(id.AddNodesRequest_Encoding_DefaultBinary, node.AddNodes)
	s.RegisterHandler(id.AddReferencesRequest_Encoding_DefaultBinary, node.AddReferences)
	s.RegisterHandler(id.DeleteNodesRequest_Encoding_DefaultBinary, node.DeleteNodes)
	s.RegisterHandler(id.DeleteReferencesRequest_Encoding_DefaultBinary, node.DeleteReferences)

	view := &ViewService{s}
	s.RegisterHandler(id.BrowseRequest_Encoding_DefaultBinary, view.Browse)
	s.RegisterHandler(id.BrowseNextRequest_Encoding_DefaultBinary, view.BrowseNext)
	s.RegisterHandler(id.TranslateBrowsePathsToNodeIDsRequest_Encoding_DefaultBinary, view.TranslateBrowsePathsToNodeIDs)
	s.RegisterHandler(id.RegisterNodesRequest_Encoding_DefaultBinary, view.RegisterNodes)
	s.RegisterHandler(id.UnregisterNodesRequest_Encoding_DefaultBinary, view.UnregisterNodes)

	query := &QueryService{s}
	s.RegisterHandler(id.QueryFirstRequest_Encoding_DefaultBinary, query.QueryFirst)
	s.RegisterHandler(id.QueryNextRequest_Encoding_DefaultBinary, query.QueryNext)

	attr := &AttributeService{s}
	s.RegisterHandler(id.ReadRequest_Encoding_DefaultBinary, attr.Read)
	s.RegisterHandler(id.HistoryReadRequest_Encoding_DefaultBinary, attr.HistoryRead)
	s.RegisterHandler(id.WriteRequest_Encoding_DefaultBinary, attr.Write)
	s.RegisterHandler(id.HistoryUpdateRequest_Encoding_DefaultBinary, attr.HistoryUpdate)

	method := &MethodService{s}
	// s.registerHandler(id.CallMethodRequest_Encoding_DefaultBinary, method.CallMethod) // todo(fs): I think this is bogus
	s.RegisterHandler(id.CallRequest_Encoding_DefaultBinary, method.Call)

	sub := &SubscriptionService{
		srv:  s,
		Subs: make(map[uint32]*Subscription),
	}
	s.SubscriptionService = sub
	s.RegisterHandler(id.CreateSubscriptionRequest_Encoding_DefaultBinary, sub.CreateSubscription)
	s.RegisterHandler(id.ModifySubscriptionRequest_Encoding_DefaultBinary, sub.ModifySubscription)
	s.RegisterHandler(id.SetPublishingModeRequest_Encoding_DefaultBinary, sub.SetPublishingMode)
	s.RegisterHandler(id.PublishRequest_Encoding_DefaultBinary, sub.Publish)
	s.RegisterHandler(id.RepublishRequest_Encoding_DefaultBinary, sub.Republish)
	s.RegisterHandler(id.TransferSubscriptionsRequest_Encoding_DefaultBinary, sub.TransferSubscriptions)
	s.RegisterHandler(id.DeleteSubscriptionsRequest_Encoding_DefaultBinary, sub.DeleteSubscriptions)

	item := &MonitoredItemService{
		SubService: sub,
		Items:      make(map[uint32]*MonitoredItem),
		Nodes:      make(map[string][]*MonitoredItem),
		Subs:       make(map[uint32][]*MonitoredItem),
	}
	s.MonitoredItemService = item
	// s.registerHandler(id.MonitoredItemCreateRequest_Encoding_DefaultBinary, item.MonitoredItemCreate)
	s.RegisterHandler(id.CreateMonitoredItemsRequest_Encoding_DefaultBinary, item.CreateMonitoredItems)
	//s.RegisterHandler(id.CreateMonitoredItemsRequest_Encoding_DefaultBinary, s.CreateMonitoredItems)
	// s.registerHandler(id.MonitoredItemModifyRequest_Encoding_DefaultBinary, item.MonitoredItemModify)
	s.RegisterHandler(id.ModifyMonitoredItemsRequest_Encoding_DefaultBinary, item.ModifyMonitoredItems)
	s.RegisterHandler(id.SetMonitoringModeRequest_Encoding_DefaultBinary, item.SetMonitoringMode)
	s.RegisterHandler(id.SetTriggeringRequest_Encoding_DefaultBinary, item.SetTriggering)
	s.RegisterHandler(id.DeleteMonitoredItemsRequest_Encoding_DefaultBinary, item.DeleteMonitoredItems)
}

// This function allows you to overwrite a handler before you call start.
func (s *Server) RegisterHandler(typeID uint16, h Handler) {
	_, ok := s.handlers[typeID]
	if !ok {
		s.handlers[typeID] = h
	}
}

func (s *Server) handleService(ctx context.Context, sc *uasc.SecureChannel, reqID uint32, req ua.Request) {
	if s.cfg.logger != nil {
		s.cfg.logger.Debug("handleService: Got: %T\n", req)
	}
	startedAt := time.Now()
	serviceType := "unknown"
	if req != nil {
		serviceType = fmt.Sprintf("%T", req)
	}
	emitDiagInfo(s.cfg.logger, diagPayload{
		Event:           "service_dispatch_start",
		ServiceType:     serviceType,
		RequestID:       reqID,
		SecureChannelID: secureChannelID(sc),
		RemoteAddr:      remoteAddr(sc),
	})

	var resp ua.Response
	var err error

	typeID := ua.ServiceTypeID(req)
	h, ok := s.handlers[typeID]
	if ok {
		if code := s.checkSession(sc, typeID, req); code != ua.StatusOK {
			err = code
		} else {
			resp, err = s.callHandler(h, sc, req, reqID)
		}
	} else {
		if typeID == 0 {
			if s.cfg.logger != nil {
				s.cfg.logger.Warn("unknown service %T. Did you call register?", req)
			}
		}
		err = ua.StatusBadServiceUnsupported
	}
	durationMs := time.Since(startedAt).Milliseconds()
	endPayload := diagPayload{
		Event:           "service_dispatch_end",
		ServiceType:     serviceType,
		RequestID:       reqID,
		SecureChannelID: secureChannelID(sc),
		RemoteAddr:      remoteAddr(sc),
		DurationMs:      &durationMs,
	}
	if err != nil {
		endPayload.Event = "service_dispatch_error"
		endPayload.ErrorText = err.Error()
		// Refusals the session service logs, bounded per host, where it makes
		// them; a warning here for each attempt would undo that.
		if reportedRefusal(req, err) {
			emitDiagInfo(s.cfg.logger, endPayload)
		} else {
			emitDiagWarn(s.cfg.logger, endPayload)
		}
	} else {
		emitDiagInfo(s.cfg.logger, endPayload)
	}
	if durationMs > 1000 {
		emitDiagWarn(s.cfg.logger, diagPayload{
			Event:           "service_dispatch_slow",
			ServiceType:     serviceType,
			RequestID:       reqID,
			SecureChannelID: secureChannelID(sc),
			RemoteAddr:      remoteAddr(sc),
			DurationMs:      &durationMs,
		})
	}

	if err != nil {
		// The fault echoes the request's handle, so a client that matches
		// responses on it sees the refusal rather than a mismatched response.
		statusCode, ok := err.(ua.StatusCode)
		if !ok {
			statusCode = ua.StatusBadUnexpectedError
		}
		resp = &ua.ServiceFault{ResponseHeader: responseHeader(requestHandle(req), statusCode)}
	}

	if resp == nil {
		return
	}

	err = sc.SendResponseWithContext(ctx, reqID, resp)
	if err != nil {
		if s.cfg.logger != nil {
			s.cfg.logger.Warn("Error sending response: %s\n", err)
		}
	}
}

// reportedRefusal says whether the handler has already logged err through
// warnRefusal: any ActivateSession refusal, and a CreateSession whose client
// certificate is not the channel's. Other CreateSession errors, such as a
// failure to make a nonce, are the server's own and still warn here.
func reportedRefusal(req ua.Request, err error) bool {
	switch req.(type) {
	case *ua.ActivateSessionRequest:
		return true
	case *ua.CreateSessionRequest:
		return errors.Is(err, ua.StatusBadSecurityChecksFailed)
	}
	return false
}

// sessionlessServices may be called without an activated session: discovery,
// and the session services that create, activate or cancel one. CloseSession is
// not here: it is checked against the session's own channel (see checkSession).
var sessionlessServices = map[uint16]bool{
	id.FindServersRequest_Encoding_DefaultBinary:          true,
	id.FindServersOnNetworkRequest_Encoding_DefaultBinary: true,
	id.GetEndpointsRequest_Encoding_DefaultBinary:         true,
	id.RegisterServerRequest_Encoding_DefaultBinary:       true,
	id.RegisterServer2Request_Encoding_DefaultBinary:      true,
	id.CreateSessionRequest_Encoding_DefaultBinary:        true,
	id.ActivateSessionRequest_Encoding_DefaultBinary:      true,
	id.CancelRequest_Encoding_DefaultBinary:               true,
}

// checkSession enforces that every other service runs on a session that
// ActivateSession accepted, over the channel it was activated on
// (Part 4, 5.6.3.1). Without this, a client could skip ActivateSession, and
// with it authentication, and still read and subscribe.
func (s *Server) checkSession(sc *uasc.SecureChannel, typeID uint16, req ua.Request) ua.StatusCode {
	if sessionlessServices[typeID] {
		return ua.StatusOK
	}
	hdr := req.Header()
	closing := typeID == id.CloseSessionRequest_Encoding_DefaultBinary
	if hdr == nil || hdr.AuthenticationToken == nil {
		if closing {
			return ua.StatusOK // nothing to close; the handler answers
		}
		return ua.StatusBadSessionIDInvalid
	}
	sess := s.sb.Session(hdr.AuthenticationToken)
	if sess == nil {
		if closing {
			return ua.StatusOK // already gone; closing it again is not an error
		}
		return ua.StatusBadSessionIDInvalid
	}
	if !sess.activated.Load() {
		if closing {
			// A session that was never activated may be abandoned only from
			// the channel that created it.
			if sess.createChannelID == sc.ID() {
				return ua.StatusOK
			}
			return ua.StatusBadSecureChannelIDInvalid
		}
		return ua.StatusBadSessionNotActivated
	}
	if sess.channelID.Load() != sc.ID() {
		return ua.StatusBadSecureChannelIDInvalid
	}
	if !s.touchSession(sess) {
		return ua.StatusBadSessionIDInvalid
	}
	return ua.StatusOK
}

// callHandler runs a service handler. The dispatcher is one goroutine for the
// whole server, so a panic in a handler becomes a fault for that request
// instead of ending the process.
func (s *Server) callHandler(h Handler, sc *uasc.SecureChannel, req ua.Request, reqID uint32) (resp ua.Response, err error) {
	defer func() {
		if r := recover(); r != nil {
			if s.cfg.logger != nil {
				s.cfg.logger.Error("recovered from a panic handling %T: %v\n%s", req, r, rdebug.Stack())
			}
			resp, err = nil, ua.StatusBadInternalError
		}
	}()
	return h(sc, req, reqID)
}

// requestHandle is the client's handle for req, or 0 if it has no header.
func requestHandle(req ua.Request) uint32 {
	if req == nil {
		return 0
	}
	if h := req.Header(); h != nil {
		return h.RequestHandle
	}
	return 0
}

func responseHeader(reqID uint32, statusCode ua.StatusCode) *ua.ResponseHeader {
	return &ua.ResponseHeader{
		Timestamp:          time.Now(),
		RequestHandle:      reqID,
		ServiceResult:      statusCode,
		ServiceDiagnostics: &ua.DiagnosticInfo{},
		StringTable:        []string{},
		AdditionalHeader:   ua.NewExtensionObject(nil),
	}
}

func serviceUnsupported(hdr *ua.RequestHeader) ua.Response {
	return &ua.ServiceFault{
		ResponseHeader: responseHeader(hdr.RequestHandle, ua.StatusBadServiceUnsupported),
	}
}

func safeReq[T ua.Request](r ua.Request) (T, error) {
	var t T
	req, ok := r.(T)
	if !ok {
		//debug.Printf("expected %T, got %T", t, r)
		return t, ua.StatusBadRequestTypeInvalid
	}
	return req, nil
}

// func handleServiceFault(s *Server, sc *uasc.SecureChannel, r ua.Request) (ua.Response, error) {
// 	debug.Printf("Handling %T", r)

// 	req, ok := r.(*ua.ServiceFault)
// 	if !ok {
// 		debug.Printf("handleServiceFault: Expected *ua.ServiceFault, got %T", r)
// 		return nil, ua.StatusBadRequestTypeInvalid
// 	}
// 	debug.Printf("Got ServiceFault: %s", req.ResponseHeader.ServiceResult)

// 	// No response required
// 	return nil, nil
// }
