package domain

import (
	"context"
	"fmt"
	"strconv"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// QueryDirectoryCheckpoint retains only source tokens, never a client lease.
// A DC-wide USN change conservatively requires restarting the enumeration.
func (d *Domain) QueryDirectoryCheckpoint(ctx context.Context) (func(context.Context) error, error) {
	generation := d.ProxyReadCacheGeneration()
	read := func(ctx context.Context) (string, string, string, error) {
		session, err := d.WithContext(ctx).BorrowMachineReadSession()
		if err != nil {
			return "", "", "", err
		}
		defer session.Close()
		result, err := session.SearchBounded(ctx, ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
			"(objectClass=*)", []string{"highestCommittedUSN"}, nil), 4096)
		if err != nil {
			return "", "", "", err
		}
		if result == nil || len(result.Entries) != 1 || result.Entries[0] == nil || result.Entries[0].DN != "" || len(result.Referrals) != 0 {
			return "", "", "", fmt.Errorf("directory enumeration source checkpoint unavailable")
		}
		usn, err := ldapattr.SingleAttribute(result.Entries[0], "highestCommittedUSN")
		if err != nil {
			return "", "", "", fmt.Errorf("read directory checkpoint USN: %w", err)
		}
		if value, err := strconv.ParseUint(usn, 10, 64); err != nil || value == 0 || !session.Current() || generation != d.ProxyReadCacheGeneration() {
			return "", "", "", identityChanged()
		}
		return session.DC(), session.Identity(), usn, nil
	}
	dc, identity, usn, err := read(ctx)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		if generation != d.ProxyReadCacheGeneration() {
			return identityChanged()
		}
		actualDC, actualIdentity, actualUSN, err := read(ctx)
		if err != nil {
			return err
		}
		if actualDC != dc || actualIdentity != identity || actualUSN != usn {
			return identityChanged()
		}
		return nil
	}, nil
}
