package windowsinstall

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestTransactionEveryMutationAndPartialFailure(t *testing.T) {
	for _, partial := range []bool{false, true} {
		for fail := 0; fail <= 6; fail++ {
			t.Run(fmtCase(partial, fail), func(t *testing.T) {
				state := []int{10, 20, 30, 40, 50, 60}
				before := append([]int(nil), state...)
				cause := errors.New("injected")
				var undoOrder []int
				tx := Transaction{Verify: func(context.Context) error {
					if fail == 6 {
						return cause
					}
					return nil
				}}
				for index := range state {
					tx.Actions = append(tx.Actions, Action{Name: string(rune('a' + index)), Apply: func(context.Context) (Undo, error) {
						previous := state[index]
						state[index] = -1
						undo := func(ctx context.Context) error {
							if ctx.Err() != nil {
								t.Fatal("rollback inherited failed operation context")
							}
							undoOrder = append(undoOrder, index)
							state[index] = previous
							return nil
						}
						if partial && index == fail {
							return undo, cause
						}
						return undo, nil
					}})
				}
				if !partial {
					tx.AfterMutation = func(name string) error {
						if int(name[0]-'a') == fail {
							return cause
						}
						return nil
					}
				}
				if !errors.Is(tx.Run(t.Context()), cause) || !reflect.DeepEqual(state, before) {
					t.Fatalf("rollback did not preserve prior state: %v", state)
				}
				last := min(fail, 5)
				for _, index := range undoOrder {
					if index != last {
						t.Fatalf("undo order: %v", undoOrder)
					}
					last--
				}
				if last != -1 {
					t.Fatalf("missing undo: %v", undoOrder)
				}
			})
		}
	}
}

func fmtCase(partial bool, fail int) string {
	prefix := "after-"
	if partial {
		prefix = "partial-"
	}
	return prefix + strconv.Itoa(fail)
}

func TestTransactionCancellationAndIncompleteRollback(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cause, rollbackFailure := errors.New("apply"), errors.New("restore")
	called := 0
	tx := Transaction{
		Actions: []Action{
			{Name: "first", Apply: func(context.Context) (Undo, error) {
				return func(ctx context.Context) error {
					called++
					if ctx.Err() != nil {
						t.Fatal(ctx.Err())
					}
					return nil
				}, nil
			}},
		},
		Verify: func(context.Context) error { cancel(); return cause },
	}
	if !errors.Is(tx.Run(ctx), cause) || called != 1 {
		t.Fatal("canceled verification did not roll back")
	}
	tx.Actions = append(tx.Actions, Action{Name: "second", Apply: func(context.Context) (Undo, error) {
		return func(context.Context) error { called++; return rollbackFailure }, cause
	}})
	called = 0
	err := tx.Run(t.Context())
	var incomplete *RollbackError
	if !errors.As(err, &incomplete) || !errors.Is(err, cause) || !errors.Is(err, rollbackFailure) || called != 2 {
		t.Fatalf("lost rollback failure or skipped earlier undo: %v", err)
	}
}

func TestTransactionRejectsInvalidPlansBeforeMutation(t *testing.T) {
	for _, tx := range []Transaction{
		{},
		{Verify: func(context.Context) error { return nil }},
		{Actions: []Action{{Name: "a"}}, Verify: func(context.Context) error { return nil }},
		{RollbackTimeout: time.Hour, Actions: []Action{{Name: "a", Apply: func(context.Context) (Undo, error) {
			t.Fatal("invalid transaction mutated state")
			return nil, nil
		}}}, Verify: func(context.Context) error { return nil }},
	} {
		if tx.Run(t.Context()) == nil {
			t.Fatal("accepted invalid transaction")
		}
	}
}
