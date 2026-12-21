// Package server serves winbindd-compatible requests and supervised local query endpoints.
package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// RequestHandler handles one decoded winbindd request. The server takes
// ownership of the returned response, including its extra data, for the write.
type RequestHandler interface {
	HandleRequest(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

// ContextRequestHandler handles a winbindd request with a lifecycle context.
// It transfers ownership of the response as RequestHandler does.
type ContextRequestHandler interface {
	HandleRequestContext(context.Context, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

// DeferredHandler waits for a request handler to become available after server startup.
type DeferredHandler struct {
	mu              sync.RWMutex
	handler         RequestHandler
	ready           chan struct{}
	requestCounters *stats.RequestCounters
}

const (
	deferredHandlerTimeout    = 5 * time.Second
	winbindErrorStructVersion = 2
)

func handleRequestContext(ctx context.Context, handler RequestHandler, req *protocol.WinbinddRequest, counters *stats.RequestCounters) (*protocol.WinbinddResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	started := time.Now()
	var response *protocol.WinbinddResponse
	var err error
	defer func() {
		counters.ObserveRequest("nss", time.Since(started), err, response == nil || response.Result != protocol.WinbindResultOK)
	}()
	if handler == nil {
		err = errors.New("winbind request handler is nil")
		return nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = fmt.Errorf("before handling winbind request: %w", ctxErr)
		return nil, err
	}
	if contextual, ok := handler.(ContextRequestHandler); ok {
		response, err = contextual.HandleRequestContext(ctx, req)
	} else {
		response, err = handler.HandleRequest(req)
	}
	if err != nil {
		err = fmt.Errorf("handle winbind request: %w", err)
	}
	return response, err
}

// NewDeferredHandler creates an unconfigured handler whose requests wait until SetHandler succeeds.
func NewDeferredHandler(counters *stats.RequestCounters) *DeferredHandler {
	return &DeferredHandler{ready: make(chan struct{}), requestCounters: counters}
}

// SetHandler publishes the delegate and releases requests waiting for readiness.
func (d *DeferredHandler) SetHandler(handler RequestHandler) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.handler = handler
	if d.ready != nil {
		select {
		case <-d.ready:
		default:
			close(d.ready)
		}
	}
	d.mu.Unlock()
}

// HandleRequest handles a request with a bounded background context.
func (d *DeferredHandler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), deferredHandlerTimeout)
	defer cancel()
	return d.HandleRequestContext(ctx, req)
}

// HandleRequestContext waits for a delegate or context cancellation before handling a request.
func (d *DeferredHandler) HandleRequestContext(ctx context.Context, req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if d == nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: winbindErrorStructVersion}, errors.New("handler not ready")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.RLock()
	h := d.handler
	ready := d.ready
	d.mu.RUnlock()
	if h != nil {
		return handleRequestContext(ctx, h, req, d.requestCounters)
	}
	if ready == nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: winbindErrorStructVersion}, errors.New("handler not ready")
	}
	select {
	case <-ready:
		d.mu.RLock()
		h = d.handler
		d.mu.RUnlock()
		if h != nil {
			return handleRequestContext(ctx, h, req, d.requestCounters)
		}
	case <-ctx.Done():
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: winbindErrorStructVersion}, fmt.Errorf("wait for winbind handler: %w", ctx.Err())
	}
	return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: winbindErrorStructVersion}, errors.New("handler not ready")
}
