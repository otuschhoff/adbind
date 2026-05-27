package domain

import "context"

// BackgroundScannerStarter is implemented by handlers that expose background scanner startup.
type BackgroundScannerStarter interface {
	StartBackgroundScanners()
}

// StartBackgroundScannersWhenReady starts handler scanners after LDAP lifecycle readiness.
// If LDAP is already online, scanners are started immediately.
func (d *Domain) StartBackgroundScannersWhenReady(ctx context.Context, starter BackgroundScannerStarter) {
	if d == nil || starter == nil {
		return
	}

	if d.State() >= StateLDAPOnline {
		starter.StartBackgroundScanners()
		return
	}

	if ctx == nil {
		ctx = context.Background()
	}

	go func() {
		if err := d.WaitFor(ctx, TargetLDAPOnline); err != nil {
			return
		}
		starter.StartBackgroundScanners()
	}()
}
