package ldapread

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrInvalidProfile indicates an unsupported read policy or out-of-range bound.
	ErrInvalidProfile = errors.New("invalid LDAP read profile")
	// ErrPermissionRejected identifies a complete access denial on a retained protected session.
	ErrPermissionRejected = errors.New("complete LDAP permission rejection on retained session")
)

// PagingPolicy controls whether a complete search requests paging.
type PagingPolicy uint8

const (
	// PagingAutomatic uses managed paging for searches that can return multiple entries.
	PagingAutomatic PagingPolicy = iota
	// PagingUnpaged requests a complete result without a paging control.
	PagingUnpaged
)

// Profile bounds one complete read. MaxAttributes is per entry; MaxValues is
// per LDAP response/page, not per attribute. MaxBytes covers estimated retained
// entry/control memory across all pages. MaxFrameBytes bounds each decrypted
// LDAP message before decoding. Zero numeric fields select finite defaults.
type Profile struct {
	PageSize         int
	MaxEntries       int
	MaxBytes         int
	MaxAttributes    int
	MaxValues        int
	MaxFrameBytes    int
	OperationTimeout time.Duration
	Paging           PagingPolicy
	// IgnoreSearchReferences discards search-reference messages without chasing
	// their URLs. Final LDAP result errors (including referrals) still fail.
	// False retains strict rejection; true is an explicit legacy-read policy.
	IgnoreSearchReferences bool
	// KeepPermissionRejectedSession permits an explicit ACL fallback after a
	// complete insufficient-access reply on a healthy protected connection.
	// It never replays requests; all other failed reads discard the session.
	KeepPermissionRejectedSession bool
}

const (
	defaultProfilePageSize      = 256
	defaultProfileMaxEntries    = 1000
	defaultProfileMaxBytes      = 16 << 20
	defaultProfileMaxAttributes = 128
	defaultProfileMaxValues     = 8192
	defaultProfileMaxFrameBytes = 1 << 20
)

// DefaultProfile returns the finite defaults for a complete read.
func DefaultProfile() Profile {
	return Profile{
		PageSize: defaultProfilePageSize, MaxEntries: defaultProfileMaxEntries, MaxBytes: defaultProfileMaxBytes,
		MaxAttributes: defaultProfileMaxAttributes, MaxValues: defaultProfileMaxValues,
		MaxFrameBytes: defaultProfileMaxFrameBytes, OperationTimeout: OperationTimeout,
	}
}

// NormalizeProfile fills default bounds and validates the resulting policy.
func NormalizeProfile(profile Profile) (Profile, error) {
	defaults := DefaultProfile()
	if err := normalizeReadBounds(&profile, defaults); err != nil {
		return Profile{}, err
	}
	if profile.OperationTimeout == 0 {
		profile.OperationTimeout = defaults.OperationTimeout
	}
	if profile.OperationTimeout <= 0 || profile.OperationTimeout > 5*time.Minute {
		return Profile{}, fmt.Errorf("%w: OperationTimeout must be positive and at most five minutes", ErrInvalidProfile)
	}
	if err := normalizePageSize(&profile, defaults.PageSize); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

func normalizeReadBounds(profile *Profile, defaults Profile) error {
	fields := []struct {
		name               string
		value              *int
		fallback, min, max int
	}{
		{"MaxEntries", &profile.MaxEntries, defaults.MaxEntries, 1, 100000},
		{"MaxBytes", &profile.MaxBytes, defaults.MaxBytes, 1024, 256 << 20},
		{"MaxAttributes", &profile.MaxAttributes, defaults.MaxAttributes, 1, 4096},
		{"MaxValues", &profile.MaxValues, defaults.MaxValues, 1, 1 << 20},
		{"MaxFrameBytes", &profile.MaxFrameBytes, defaults.MaxFrameBytes, 1024, 64 << 20},
	}
	for _, field := range fields {
		if *field.value == 0 {
			*field.value = field.fallback
		}
		if *field.value < field.min || *field.value > field.max {
			return fmt.Errorf("%w: %s must be %d..%d", ErrInvalidProfile, field.name, field.min, field.max)
		}
	}
	return nil
}

func normalizePageSize(profile *Profile, defaultPageSize int) error {
	switch profile.Paging {
	case PagingAutomatic:
		if profile.PageSize == 0 {
			profile.PageSize = min(defaultPageSize, profile.MaxEntries)
		}
		if profile.PageSize < 1 || profile.PageSize > 4096 || profile.PageSize > profile.MaxEntries {
			return fmt.Errorf("%w: PageSize must be 1..4096 and not exceed MaxEntries", ErrInvalidProfile)
		}
	case PagingUnpaged:
		if profile.PageSize != 0 {
			return fmt.Errorf("%w: unpaged policy requires PageSize zero", ErrInvalidProfile)
		}
	default:
		return fmt.Errorf("%w: unknown paging policy", ErrInvalidProfile)
	}
	return nil
}

type profileKey struct{}

// WithProfile carries a read profile to downstream projection code.
func WithProfile(ctx context.Context, profile Profile) context.Context {
	return context.WithValue(ctx, profileKey{}, profile)
}

// ProjectionLimit returns the maximum attributes per entry for the read.
func ProjectionLimit(ctx context.Context) int {
	if profile, ok := ctx.Value(profileKey{}).(Profile); ok {
		return profile.MaxAttributes
	}
	return DefaultProfile().MaxAttributes
}

// HasProfile reports whether the context carries an explicit read profile.
func HasProfile(ctx context.Context) bool {
	_, ok := ctx.Value(profileKey{}).(Profile)
	return ok
}
