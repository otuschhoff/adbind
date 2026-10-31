package main

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
)

func TestRecipientFailurePoliciesStayDistinct(t *testing.T) {
	cause := errors.New("cleanup failure")
	for _, scenario := range []struct {
		err   error
		code  int
		label string
	}{
		{directory.ErrNotFound, 3, "recipient not found"},
		{directory.ErrAmbiguous, 4, "recipient ambiguous"},
		{directory.ErrMissingAttribute, 5, "mail attribute missing"},
		{directory.ErrAmbiguousAttribute, 6, "mail attribute ambiguous"},
		{errMailbox, 7, "mailbox rejected"},
		{context.DeadlineExceeded, 75, "directory or mailbox failure"},
		{&cleanupError{errors.Join(directory.ErrNotFound, cause)}, 75, "cleanup failure"},
	} {
		code, label := classify(scenario.err)
		if code != scenario.code || label != scenario.label {
			t.Fatal(scenario.err, code, label)
		}
	}
}
