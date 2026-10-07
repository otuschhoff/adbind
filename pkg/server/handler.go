package server

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

type RequestHandler interface {
	HandleRequest(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

type ContextRequestHandler interface {
	HandleRequestContext(context.Context, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

type protocolVersionProvider interface {
	EffectiveProtocolVersion() int
}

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

func NewDeferredHandler() *DeferredHandler {
	return &DeferredHandler{ready: make(chan struct{})}
}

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

func (d *DeferredHandler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.HandleRequestContext(ctx, req)
}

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
