package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
)

// RunForeground runs the service engine under a caller-managed context.
func RunForeground(ctx context.Context, opts Options, factory Factory) error {
	return run(ctx, opts, factory, openPlatform, nil)
}

// IsService reports whether the current process was launched as a Windows service.
func IsService() (bool, error) {
	service, err := svc.IsWindowsService()
	if err != nil {
		return service, fmt.Errorf("check whether SCM launched the process: %w", err)
	}
	return service, nil
}

type scmHandler struct {
	opts    Options
	factory Factory
	mu      sync.Mutex
	err     error
}

func (h *scmHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, updates chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	phases := make(chan string, 8)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, h.opts, h.factory, openPlatform, func(phase string) {
			select {
			case phases <- phase:
			case <-ctx.Done():
			}
		})
	}()
	current := svc.Status{State: svc.StartPending, CheckPoint: 1, WaitHint: uint32(h.opts.StartTimeout.Milliseconds())}
	updates <- current
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case phase := <-phases:
			switch phase {
			case "running":
				current = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			case "stopping":
				current = svc.Status{State: svc.StopPending, CheckPoint: 1, WaitHint: uint32(h.opts.ShutdownTimeout.Milliseconds())}
			default:
				continue
			}
			updates <- current
		case <-tick.C:
			if current.State == svc.StartPending || current.State == svc.StopPending {
				current.CheckPoint++
				updates <- current
			}
		case request := <-requests:
			switch request.Cmd {
			case svc.Stop, svc.Shutdown:
				cancel()
				current = svc.Status{State: svc.StopPending, CheckPoint: 1, WaitHint: uint32(h.opts.ShutdownTimeout.Milliseconds())}
				updates <- current
			case svc.Interrogate:
				updates <- current
			}
		case err := <-done:
			h.mu.Lock()
			h.err = err
			h.mu.Unlock()
			if err != nil {
				diagnosticTo(h.opts.Logger, "service_lifecycle_failed")
				return true, 1
			}
			return false, 0
		}
	}
}

// RunSCM registers and runs the process with the Windows Service Control Manager.
func RunSCM(opts Options, factory Factory) error {
	var err error
	opts, err = normalize(opts)
	if err != nil {
		return err
	}
	service, err := IsService()
	if err != nil || !service {
		return errors.Join(errors.New("--service requires an SCM-launched process"), err)
	}
	handler := &scmHandler{opts: opts, factory: factory}
	if err := svc.Run(opts.Name, handler); err != nil {
		return fmt.Errorf("dispatch service through SCM: %w", err)
	}
	handler.mu.Lock()
	defer handler.mu.Unlock()
	return handler.err
}
