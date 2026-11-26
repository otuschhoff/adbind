//go:build linux

package automount

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPublisherEveryBootstrapBoundary(t *testing.T) {
	probe, paths, deps := publisherFixture(t, false)
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	paths.state = "/var/lib/adbind/bootstrap-probe"
	var points []string
	paths.fault = func(point string) error { points = append(points, point); return nil }
	opened, err := openPublisherPaths(t.Context(), deps, paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	for index, point := range points {
		t.Run(fmt.Sprintf("%03d", index), func(t *testing.T) {
			p, paths, deps := publisherFixture(t, false)
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			paths.state = fmt.Sprintf("/var/lib/adbind/bootstrap-%d", index)
			calls := 0
			paths.fault = func(string) error {
				at := calls
				calls++
				if at == index {
					return unix.ENOSPC
				}
				return nil
			}
			p, err := openPublisherPaths(t.Context(), deps, paths)
			if p != nil || !errors.Is(err, unix.ENOSPC) {
				t.Fatal("bootstrap fault did not propagate", point, err)
			}
			paths.fault = nil
			p, err = openPublisherPaths(t.Context(), deps, paths)
			if err != nil {
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("incomplete bootstrap did not fail closed", point, err)
				}
				return
			}
			defer closeAutomountFixture(t, p)
			state, err := p.State(t.Context())
			if err != nil || state.Serial != 0 || state.Pending {
				t.Fatal("bootstrap falsely committed state", point, state, err)
			}
		})
	}
}

func TestPublisherEveryNativeFixtureBoundary(t *testing.T) {
	probe, _, _ := publisherFixture(t, true)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	var points []string
	isFixture := func(point string) bool {
		for _, name := range verificationTargets() {
			if strings.HasSuffix(point, ":"+name) {
				return true
			}
		}
		return false
	}
	probe.fault = func(point string) error {
		if isFixture(point) {
			points = append(points, point)
		}
		return nil
	}
	publishFixture(t, probe, g)
	if len(points) != len(verificationTargets())*10 {
		t.Fatal("fixture persistence boundaries missing", len(points))
	}
	for index, point := range points {
		t.Run(fmt.Sprintf("%03d", index), func(t *testing.T) {
			p, paths, deps := publisherFixture(t, true)
			calls := 0
			p.fault = func(point string) error {
				if isFixture(point) {
					at := calls
					calls++
					if at == index {
						return unix.ENOSPC
					}
				}
				return nil
			}
			plan, err := p.Plan(t.Context(), g)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := p.Stage(t.Context(), plan)
			if err == nil {
				err = tx.Apply(t.Context())
			}
			if err == nil {
				err = tx.Commit(t.Context())
			}
			if !errors.Is(err, unix.ENOSPC) {
				t.Fatal("native fixture fault did not propagate", point, err)
			}
			if closeErr := p.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			p, err = openPublisherPaths(t.Context(), deps, paths)
			if err != nil {
				t.Fatal(err)
			}
			defer closeAutomountFixture(t, p)
			tx, err = p.Recover(t.Context())
			if err != nil {
				t.Fatal("fixture fault lost recovery journal", err)
			}
			if tx != nil {
				if err := tx.Rollback(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := tx.FinishRollback(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if p.current.Serial == 1 {
				assertPublished(t, p, g)
			} else if p.current.Serial != 0 {
				t.Fatal("fixture fault falsely committed an intermediate generation")
			}
		})
	}
}

func TestPublisherEveryPersistenceBoundaryRecovery(t *testing.T) {
	for _, scenario := range []string{"replace", "remove-add"} {
		t.Run(scenario, func(t *testing.T) {
			_, _, old := renderedFixture(t, "sun", "team", "host:/old")
			key := "team"
			if scenario == "remove-add" {
				key = "new"
			}
			_, _, next := renderedFixture(t, "sun", key, "host:/new")
			probe, _, _ := publisherFixture(t, false)
			publishFixture(t, probe, old)
			var points []string
			probe.fault = func(point string) error { points = append(points, point); return nil }
			publishFixture(t, probe, next)
			for _, operation := range []string{"create:", "write:", "fsync:", "rename:", "rename-install:", "delete:", "symlink:"} {
				found := false
				for _, point := range points {
					found = found || strings.Contains(point, operation)
				}
				if !found {
					t.Fatal("persistence boundary not exercised", operation)
				}
			}
			t.Logf("injecting %d persistence boundaries", len(points))
			for index, point := range points {
				t.Run(fmt.Sprintf("%03d-%s", index, strings.SplitN(point, ":", 3)[1]), func(t *testing.T) {
					p, paths, deps := publisherFixture(t, false)
					publishFixture(t, p, old)
					calls := 0
					injected := false
					p.fault = func(string) error {
						current := calls
						calls++
						if current == index {
							injected = true
							return unix.ENOSPC
						}
						return nil
					}
					plan, err := p.Plan(t.Context(), next)
					if err != nil {
						t.Fatal(err)
					}
					tx, err := p.Stage(t.Context(), plan)
					if err == nil {
						err = tx.Apply(t.Context())
					}
					if err == nil {
						err = tx.Commit(t.Context())
					}
					if !injected || err == nil || !errors.Is(err, unix.ENOSPC) {
						t.Fatal("fault did not propagate", point, injected, err)
					}
					if publisherCloseErr := p.Close(); publisherCloseErr != nil {
						t.Fatal(publisherCloseErr)
					}
					reopened, err := openPublisherPaths(t.Context(), deps, paths)
					if err != nil {
						t.Fatal("restart rejected recoverable state:", point, err)
					}
					defer closeAutomountFixture(t, reopened)
					pending, err := reopened.Recover(t.Context())
					if err != nil {
						t.Fatal("recovery discovery failed:", point, err)
					}
					if pending != nil {
						if rollbackErr := pending.Rollback(t.Context()); rollbackErr != nil {
							t.Fatal("rollback failed:", point, rollbackErr)
						}
						if finishRollbackErr := pending.FinishRollback(t.Context()); finishRollbackErr != nil {
							t.Fatal("rollback acknowledgement failed:", point, finishRollbackErr)
						}
					}
					switch reopened.current.Hash {
					case old.Hash:
						assertPublished(t, reopened, old)
					case next.Hash:
						assertPublished(t, reopened, next)
					default:
						t.Fatal("recovery falsely committed an intermediate generation", point)
					}
					if reopened.pending != nil {
						t.Fatal("completed recovery retained pending state")
					}
					entries, err := os.ReadDir(reopened.physical(paths.units))
					if err != nil {
						t.Fatal(err)
					}
					for _, entry := range entries {
						if strings.HasPrefix(entry.Name(), ".adbind-automount-stage-") {
							t.Fatal("transaction stage leaked after recovery", point)
						}
					}
				})
			}
		})
	}
}

func TestPublisherRollbackFailureRetainsJournalAndPriorInodes(t *testing.T) {
	p, paths, deps := publisherFixture(t, false)
	_, _, old := renderedFixture(t, "sun", "team", "host:/old")
	_, _, next := renderedFixture(t, "sun", "team", "host:/new")
	publishFixture(t, p, old)
	plan, err := p.Plan(t.Context(), next)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := p.Stage(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	failed := false
	p.fault = func(point string) error {
		if !failed && strings.HasPrefix(point, "after:rename-install:") {
			failed = true
			return unix.ENOSPC
		}
		if failed && strings.HasPrefix(point, "before:rename-install:") {
			return unix.EIO
		}
		return nil
	}
	if applyErr := tx.Apply(t.Context()); applyErr == nil || !errors.Is(applyErr, ErrRecoveryRequired) || !errors.Is(applyErr, unix.ENOSPC) || !errors.Is(applyErr, unix.EIO) {
		t.Fatal("publication failure falsely succeeded", applyErr)
	}
	p.fault = nil
	if publisherCloseErr := p.Close(); publisherCloseErr != nil {
		t.Fatal(publisherCloseErr)
	}
	p, err = openPublisherPaths(t.Context(), deps, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAutomountFixture(t, p)
	tx, err = p.Recover(t.Context())
	if err != nil || tx == nil {
		t.Fatal("failed recovery journal lost", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertPublished(t, p, old)
}

func TestPublisherVerificationFailureAndCrashBeforeVerification(t *testing.T) {
	p, paths, deps := publisherFixture(t, false)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	plan, err := p.Plan(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	bad := errors.New("private verifier diagnostic")
	p.deps.Verify = func(context.Context, string, []string) error { return bad }
	tx, err := p.Stage(t.Context(), plan)
	if tx == nil || err == nil || !errors.Is(err, bad) || strings.Contains(err.Error(), bad.Error()) {
		t.Fatal("verification failure was lost/disclosed", err)
	}
	if publisherCloseErr := p.Close(); publisherCloseErr != nil {
		t.Fatal(publisherCloseErr)
	}
	p, err = openPublisherPaths(t.Context(), deps, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAutomountFixture(t, p)
	tx, err = p.Recover(t.Context())
	if err != nil || tx == nil {
		t.Fatal(err)
	}
	if err := tx.Apply(t.Context()); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("unverified journal activated on restart", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(t.Context()); err != nil {
		t.Fatal(err)
	}
}
