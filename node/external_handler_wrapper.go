// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package node

import (
	"context"

	"lux.network/ids"
	"lux.network/node/message"
	"lux.network/node/version"
)

// externalHandlerWrapper wraps a router to implement network.ExternalHandler
type externalHandlerWrapper struct {
	router Router
}

func (e *externalHandlerWrapper) HandleInbound(ctx context.Context, msg message.InboundMessage) {
	e.router.HandleInbound(ctx, msg)
}

func (e *externalHandlerWrapper) Stop(ctx context.Context) {
	e.router.Shutdown(ctx)
}

func (e *externalHandlerWrapper) StopWithError(ctx context.Context, err error) {
	// Log the error and stop
	e.router.Shutdown(ctx)
}

func (e *externalHandlerWrapper) Connected(nodeID ids.NodeID, nodeVersion *version.Application, netID ids.ID) {
	e.router.Connected(nodeID, nodeVersion, netID)
}

func (e *externalHandlerWrapper) Disconnected(nodeID ids.NodeID) {
	e.router.Disconnected(nodeID)
}

func (e *externalHandlerWrapper) HealthCheck(ctx context.Context) (interface{}, error) {
	return e.router.HealthCheck(ctx)
}

func (e *externalHandlerWrapper) Dispatch() error {
	// This is called to start processing messages
	return nil
}
