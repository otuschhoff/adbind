package windowsjoin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

// InspectWindows obtains the existing operation lock without creating it.
// Neither authority input nor remote authentication is part of inspection.
func InspectWindows(parent context.Context, opts StatusOptions) (_ LocalStatus, err error) {
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	if validateOptionsErr := opts.validate(); validateOptionsErr != nil {
		return LocalStatus{}, validateOptionsErr
	}
	ctx, cancel := context.WithTimeout(parent, opts.Timeout)
	defer cancel()
	if contextErr := ctx.Err(); contextErr != nil {
		return LocalStatus{}, fmt.Errorf("start Windows join status inspection: %w", contextErr)
	}
	store, err := openDiskStoreMode(Options{OwnershipRecord: opts.OwnershipRecord}, false, true)
	if err != nil {
		return LocalStatus{}, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	var record Record
	if opts.OperationID != "" {
		record, err = store.loadRecord(ctx, opts.OperationID)
	} else {
		record, err = store.Ownership(ctx)
	}
	if err != nil {
		return LocalStatus{}, err
	}
	if !strings.EqualFold(record.Plan.OwnershipRecord, filepath.Join(store.root, store.ownership)) ||
		!strings.EqualFold(filepath.Dir(record.Plan.Keytab), store.root) {
		return LocalStatus{}, errors.New("ownership paths do not belong to the protected inspection directory")
	}
	if err = windowsplatform.ValidateLocalPath(record.Plan.Keytab); err != nil {
		return LocalStatus{}, fmt.Errorf("validate recorded keytab path: %w", err)
	}
	published, err := inspectedOwnership(ctx, store, record, opts.OperationID == "")
	if err != nil {
		return LocalStatus{}, err
	}
	return inspectArtifacts(ctx, record, opts.OperationID == "", published, func(name string, limit int64) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("read join status artifact: %w", err)
		}
		return store.read(filepath.Base(name), limit)
	})
}

func inspectedOwnership(ctx context.Context, store *diskStore, record Record, inspectingOwnership bool) (*Record, error) {
	if inspectingOwnership {
		return &record, nil
	}
	current, err := store.Ownership(ctx)
	if err == nil {
		return &current, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if record.Stage == Published {
		return nil, errors.New("recorded publication has no protected ownership metadata")
	}
	return nil, nil
}
