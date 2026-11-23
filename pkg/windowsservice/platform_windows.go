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
	current := pendingSCMStatus(svc.StartPending, h.opts.StartTimeout)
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
				current = pendingSCMStatus(svc.StopPending, h.opts.ShutdownTimeout)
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
			current = h.handleSCMControl(request.Cmd, current, updates, cancel)
		case err := <-done:
			return h.complete(err)
		}
	}
}

func (h *scmHandler) complete(err error) (bool, uint32) {
	h.mu.Lock()
	h.err = err
	h.mu.Unlock()
	if err != nil {
		diagnosticTo(h.opts.Logger, "service_lifecycle_failed")
		return true, 1
	}
	return false, 0
}

func (h *scmHandler) handleSCMControl(cmd svc.Cmd, current svc.Status, updates chan<- svc.Status, cancel context.CancelFunc) svc.Status {
	switch cmd {
	case svc.Stop, svc.Shutdown:
		cancel()
		current = pendingSCMStatus(svc.StopPending, h.opts.ShutdownTimeout)
		updates <- current
	case svc.Interrogate:
		updates <- current
	case svc.Pause, svc.Continue, svc.ParamChange, svc.NetBindAdd, svc.NetBindRemove,
		svc.NetBindEnable, svc.NetBindDisable, svc.DeviceEvent, svc.HardwareProfileChange,
		svc.PowerEvent, svc.SessionChange, svc.PreShutdown:
		// This service does not advertise or handle these controls.
	}
	return current
}

func pendingSCMStatus(state svc.State, timeout time.Duration) svc.Status {
	// normalize bounds service timeouts; keep the narrowing explicit at the SCM boundary.
	millis := min(max(timeout.Milliseconds(), 0), 30_000)
	return svc.Status{State: state, CheckPoint: 1, WaitHint: uint32(millis)}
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
