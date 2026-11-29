package windowsservice

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func generationPlan(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.ParseConfigPlan([]byte("runtime: {profile: windows_proxy}\n" +
		"domain: {dns_domain: retirement.example.test}\n" +
		"kerberos: {keytab: synthetic.keytab, principal: 'MACHINE$@RETIREMENT.EXAMPLE.TEST'}\n" +
		"listeners:\n  dns: {enabled: false}\n  kerberos: {enabled: false}\n  ldap: {enabled: false}\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Kerberos.Keytab = filepath.Join(t.TempDir(), "synthetic.keytab")
	if err := os.WriteFile(cfg.Kerberos.Keytab, []byte("synthetic fixture; not a usable credential"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestGenerationEngineRetainsDiagnosticsUntilFinalDrain(t *testing.T) {
	for _, scenario := range []string{"manager-first", "watcher-first", "cleanup-errors", "precanceled"} {
		t.Run(scenario, func(t *testing.T) {
			cfg := generationPlan(t)
			root := t.TempDir()
			path := filepath.Join(root, fixtureLogPath)
			synctest.Test(t, func(t *testing.T) {
				logger, err := logging.NewLoggerWithOptions(logging.Options{
					DisableConsole: true,
					File:           &logging.FileOptions{Path: path},
				})
				if err != nil {
					t.Fatal(err)
				}
				restore, err := logging.BindDefault(logger)
				if err != nil {
					t.Fatal(err)
				}
				ownerRelease, watcherRelease := make(chan struct{}), make(chan struct{})
				var ownerOnce, watcherOnce sync.Once
				releaseOwner := func() { ownerOnce.Do(func() { close(ownerRelease) }) }
				releaseWatcher := func() { watcherOnce.Do(func() { close(watcherRelease) }) }
				var closes, restores atomic.Int32
				var closeCause, restoreCause error
				if scenario == "cleanup-errors" {
					closeCause, restoreCause = errors.New("generation cleanup failure"), errors.New("binding cleanup failure")
				}
				manager := reconfigure.NewProxy(func(context.Context, *config.Config) (reconfigure.Candidate, error) {
					return reconfigure.Candidate{
						ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) { return nil, nil },
						Retire:      func() {},
						Close: func() error {
							closes.Add(1)
							<-ownerRelease
							return errors.Join(closeCause, logging.Emit(logging.Event{
								ID:       logging.EventLegacy,
								Severity: logging.SevInfo, Component: "retirement", Message: "late owner diagnostic",
							}))
						},
					}, nil
				})
				var engine *GenerationEngine
				defer func() {
					releaseOwner()
					releaseWatcher()
					if engine != nil {
						if closeEngineErr := engine.Close(context.Background()); closeEngineErr != nil &&
							!errors.Is(closeEngineErr, closeCause) && !errors.Is(closeEngineErr, restoreCause) {
							t.Error(closeEngineErr)
						}
						<-engine.watching
					}
					if closeManagerErr := manager.Close(context.Background()); closeManagerErr != nil && !errors.Is(closeManagerErr, closeCause) {
						t.Error(closeManagerErr)
					}
					if restoreErr := restore(); restoreErr != nil {
						t.Error(restoreErr)
					}
					if closeLoggerErr := logger.CloseContext(context.Background()); closeLoggerErr != nil {
						t.Error(closeLoggerErr)
					}
				}()
				source := func(context.Context) (reconfigure.Snapshot, error) {
					return reconfigure.Snapshot{Config: cfg, Fingerprint: [32]byte{1}}, nil
				}
				if reloadErr := manager.Reload(t.Context(), source, false); reloadErr != nil {
					t.Fatal(reloadErr)
				}
				service, err := proxylisteners.Start(t.Context(), cfg, proxylisteners.Forwarders{}, listeners.Options{})
				if err != nil {
					t.Fatal(err)
				}
				engine = newGenerationEngine(service, logger, manager, InstalledOptions{}, func() error {
					restores.Add(1)
					if logger.Health().Closed || manager.Status().Retired != 0 {
						t.Error("binding restored before manager drain or after logger teardown")
					}
					return errors.Join(restore(), restoreCause)
				})
				var missingContext context.Context
				if closeEngineErr := engine.Close(missingContext); closeEngineErr == nil || engine.monitor.Err() != nil ||
					manager.Status().Closed || logger.Health().Closed {
					t.Fatal("invalid context changed lifecycle ownership", closeEngineErr)
				}
				go func() {
					defer close(engine.watching)
					<-watcherRelease
					if logging.Default() != logger {
						t.Error("returning watcher lost its diagnostic binding")
					}
					if emitErr := logger.Emit(logging.Event{
						ID: logging.EventLegacy, Severity: logging.SevInfo,
						Component: "configuration", Message: "late watcher diagnostic",
					}); emitErr != nil {
						t.Error("returning watcher lost its diagnostic logger", emitErr)
					}
				}()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				wantError, wantElapsed := context.DeadlineExceeded, time.Second
				if scenario == "precanceled" {
					cancel()
					wantError, wantElapsed = context.Canceled, 0
				}
				started := time.Now()
				if closeEngineErr := engine.Close(ctx); !errors.Is(closeEngineErr, wantError) || time.Since(started) != wantElapsed {
					t.Fatal("caller shutdown was not bounded", closeEngineErr, time.Since(started))
				}

				synctest.Wait()
				assertRetained := func() {
					t.Helper()
					if restores.Load() != 0 || logger.Health().Closed || logging.Default() != logger {
						t.Fatal("caller timeout released diagnostics before final disposal")
					}
					select {
					case <-engine.closed:
						t.Fatal("engine reported final completion before both owners drained")
					default:
					}
				}
				assertRetained()
				canceled, stop := context.WithCancel(t.Context())
				stop()
				if closeEngineErr := engine.Close(canceled); !errors.Is(closeEngineErr, context.Canceled) {
					t.Fatal("another caller could not cancel its wait independently", closeEngineErr)
				}
				done := make(chan error, 1)
				go func() { done <- engine.Close(t.Context()) }()
				if scenario == "watcher-first" {
					releaseWatcher()
				} else {
					releaseOwner()
				}
				synctest.Wait()
				assertRetained()
				if scenario == "watcher-first" && manager.Status().Retired != 1 {
					t.Fatal("watcher completion forgot blocked generation ownership")
				}
				if scenario != "watcher-first" && manager.Status().Retired != 0 {
					t.Fatal("completed generation remained retained")
				}
				releaseOwner()
				releaseWatcher()
				err = <-done
				if (closeCause == nil && err != nil) || closeCause != nil &&
					(!errors.Is(err, closeCause) || !errors.Is(err, restoreCause)) {
					t.Fatal("final cleanup lost causes or retained a caller deadline", err)
				}
				if errors.Is(err, context.DeadlineExceeded) || closes.Load() != 1 || restores.Load() != 1 ||
					!logger.Health().Closed || logging.Default() == logger {
					t.Fatal("final disposal was incomplete, duplicated or latched a caller timeout", err)
				}
				if again := engine.Close(t.Context()); !errors.Is(again, closeCause) || !errors.Is(again, restoreCause) {
					t.Fatal("repeated close lost final cleanup result", again)
				}
				body, err := readFixtureLog(root)
				if err != nil || !bytes.Contains(body, []byte("late watcher diagnostic")) ||
					!bytes.Contains(body, []byte("late owner diagnostic")) {
					t.Fatal("late diagnostics were not drained to the owned destination", err, string(body))
				}
				if err := <-engine.Done(); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestGenerationEngineLateReloadRetainsDiagnosticsAndInstanceGuard(t *testing.T) {
	cfg := generationPlan(t)
	root := t.TempDir()
	path := filepath.Join(root, fixtureLogPath)
	synctest.Test(t, func(t *testing.T) {
		logger, err := logging.NewLoggerWithOptions(logging.Options{
			DisableConsole: true,
			File:           &logging.FileOptions{Path: path},
		})
		if err != nil {
			t.Fatal(err)
		}
		restore, err := logging.BindDefault(logger)
		if err != nil {
			t.Fatal(err)
		}
		manager := reconfigure.NewProxy(func(ctx context.Context, _ *config.Config) (reconfigure.Candidate, error) {
			return reconfigure.Candidate{
				ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) { return nil, nil },
				Retire:      func() {},
			}, ctx.Err()
		})
		initial := func(context.Context) (reconfigure.Snapshot, error) {
			return reconfigure.Snapshot{Config: cfg, Fingerprint: [32]byte{1}}, nil
		}
		if reloadErr := manager.Reload(t.Context(), initial, false); reloadErr != nil {
			t.Fatal(reloadErr)
		}
		service, err := proxylisteners.Start(t.Context(), cfg, proxylisteners.Forwarders{}, listeners.Options{})
		if err != nil {
			t.Fatal(err)
		}
		engine := newGenerationEngine(service, logger, manager, InstalledOptions{}, restore)
		entered, release := make(chan struct{}), make(chan struct{})
		var enteredOnce, releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		engine.watch(func(context.Context) (reconfigure.Snapshot, error) {
			enteredOnce.Do(func() { close(entered) })
			<-release
			return reconfigure.Snapshot{Config: cfg, Fingerprint: [32]byte{2}}, nil
		})
		defer func() {
			unblock()
			if closeEngineErr := engine.Close(context.Background()); closeEngineErr != nil {
				t.Error(closeEngineErr)
			}
		}()
		resource := &testResource{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, Options{ShutdownTimeout: time.Second, Logger: logger},
				func(context.Context) (Engine, error) {
					// Disabled test listeners finish immediately; keep the lifecycle
					// active while exercising the real generation shutdown/watcher.
					return &testEngine{done: make(chan error), close: engine.Close}, nil
				},
				func(*runtimeOwner) (io.Closer, error) { return resource, nil }, nil)
		}()
		synctest.Wait()
		time.Sleep(2 * time.Second)
		<-entered
		cancel()
		if waitErr := <-done; !errors.Is(waitErr, context.DeadlineExceeded) {
			t.Fatal("late source did not produce bounded shutdown timeout", waitErr)
		}
		synctest.Wait()
		if logger.Health().Closed || logging.Default() != logger || resource.isClosed() {
			t.Fatal("incomplete shutdown released diagnostics or duplicate-instance protection")
		}
		unblock()
		if closeEngineErr := engine.Close(t.Context()); closeEngineErr != nil {
			t.Fatal("completed watcher could not rejoin final cleanup", closeEngineErr)
		}
		body, err := readFixtureLog(root)
		if err != nil || !bytes.Contains(body, []byte("reload_rejected")) ||
			!bytes.Contains(body, []byte("engine_drain_failed")) {
			t.Fatal("late real watcher/runtime diagnostics escaped their owned destination", err, string(body))
		}
		if manager.Status().Generation != 1 || manager.Status().Retired != 0 {
			t.Fatal("late canceled reload published or leaked a generation", manager.Status())
		}
	})
}
