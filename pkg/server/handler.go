// Package server serves winbindd-compatible requests and supervised local query endpoints.
package server

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// RequestHandler handles one decoded winbindd request.
type RequestHandler interface {
	HandleRequest(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

// ContextRequestHandler handles a winbindd request with a lifecycle context.
type ContextRequestHandler interface {
	HandleRequestContext(context.Context, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

type protocolVersionProvider interface {
	EffectiveProtocolVersion() int
}

// DeferredHandler waits for a request handler to become available after server startup.
type DeferredHandler struct {
	mu      sync.RWMutex
	handler RequestHandler
	ready   chan struct{}
}

func handleRequestContext(ctx context.Context, handler RequestHandler, req *protocol.WinbinddRequest) (response *protocol.WinbinddResponse, err error) {
	started := time.Now()
	defer func() {
		stats.ObserveRequest("nss", time.Since(started), err, response == nil || response.Result != protocol.WINBINDD_OK)
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if contextual, ok := handler.(ContextRequestHandler); ok {
		return contextual.HandleRequestContext(ctx, req)
	}
	return handler.HandleRequest(req)
}

// NewDeferredHandler creates an unconfigured handler whose requests wait until SetHandler succeeds.
func NewDeferredHandler() *DeferredHandler {
	return &DeferredHandler{ready: make(chan struct{})}
}

// SetHandler publishes the delegate and releases requests waiting for readiness.
func (d *DeferredHandler) SetHandler(handler RequestHandler) {
	d.mu.Lock()
	d.handler = handler
	select {
	case <-d.ready:
	default:
		close(d.ready)
	}
	d.mu.Unlock()
}

// HandleRequest handles a request with a bounded background context.
func (d *DeferredHandler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.HandleRequestContext(ctx, req)
}

// HandleRequestContext waits for a delegate or context cancellation before handling a request.
func (d *DeferredHandler) HandleRequestContext(ctx context.Context, req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	d.mu.RLock()
	h := d.handler
	d.mu.RUnlock()
	if h != nil {
		return handleRequestContext(ctx, h, req)
	}
	select {
	case <-d.ready:
		d.mu.RLock()
		h = d.handler
		d.mu.RUnlock()
		if h != nil {
			return handleRequestContext(ctx, h, req)
		}
	case <-ctx.Done():
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, ctx.Err()
	}
	return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("handler not ready")
}
