package domain

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

const directoryCheckpointMaxBytes = 4096

// QueryDirectoryCheckpoint retains only source tokens, never a client lease.
// A DC-wide USN change conservatively requires restarting the enumeration.
func (d *Domain) QueryDirectoryCheckpoint(ctx context.Context) (func(context.Context) error, error) {
	if d == nil {
		return nil, errors.New("directory checkpoint requires domain")
	}
	if ctx == nil {
		return nil, errors.New("directory checkpoint requires context")
	}
	generation := d.ProxyReadCacheGeneration()
	checkpoint, err := d.readDirectoryCheckpoint(ctx, generation)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		if ctx == nil {
			return errors.New("directory checkpoint validation requires context")
		}
		if generation != d.ProxyReadCacheGeneration() {
			return identityChanged()
		}
		current, err := d.readDirectoryCheckpoint(ctx, generation)
		if err != nil {
			return err
		}
		if current != checkpoint {
			return identityChanged()
		}
		return nil
	}, nil
}

type directoryCheckpoint struct {
	dc, identity, usn string
}

func (d *Domain) readDirectoryCheckpoint(ctx context.Context, generation string) (directoryCheckpoint, error) {
	session, err := d.WithContext(ctx).BorrowMachineReadSession()
	if err != nil {
		return directoryCheckpoint{}, err
	}
	defer session.Close()
	result, err := session.SearchBounded(ctx, ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{attrHighestCommittedUSN}, nil), directoryCheckpointMaxBytes)
	if err != nil {
		return directoryCheckpoint{}, err
	}
	if result == nil || len(result.Entries) != 1 || result.Entries[0] == nil || result.Entries[0].DN != "" || len(result.Referrals) != 0 {
		return directoryCheckpoint{}, errors.New("directory enumeration source checkpoint unavailable")
	}
	usn, err := ldapattr.SingleAttribute(result.Entries[0], attrHighestCommittedUSN)
	if err != nil {
		return directoryCheckpoint{}, fmt.Errorf("read directory checkpoint USN: %w", err)
	}
	if value, err := strconv.ParseUint(usn, 10, 64); err != nil || value == 0 || !session.Current() || generation != d.ProxyReadCacheGeneration() {
		return directoryCheckpoint{}, identityChanged()
	}
	return directoryCheckpoint{dc: session.DC(), identity: session.Identity(), usn: usn}, nil
}
