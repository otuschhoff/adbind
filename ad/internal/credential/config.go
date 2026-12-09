package credential

import (
	"time"

	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
)

// Configure applies the SDK encryption policy and disables ambient KDC discovery.
func Configure(config *krbconfig.Config) {
	if config == nil {
		return
	}
	config.LibDefaults.AllowWeakCrypto = false
	config.LibDefaults.DefaultTGSEnctypes = []string{"aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"}
	config.LibDefaults.DefaultTktEnctypes = append([]string(nil), config.LibDefaults.DefaultTGSEnctypes...)
	config.LibDefaults.PermittedEnctypes = append([]string(nil), config.LibDefaults.DefaultTGSEnctypes...)
	config.LibDefaults.DefaultTGSEnctypeIDs = []int32{18, 17}
	config.LibDefaults.DefaultTktEnctypeIDs = []int32{18, 17}
	config.LibDefaults.PermittedEnctypeIDs = []int32{18, 17}
	config.LibDefaults.Canonicalize = true
	const defaultRenewLifetime = 24 * time.Hour
	if config.LibDefaults.RenewLifetime == 0 {
		config.LibDefaults.RenewLifetime = config.LibDefaults.TicketLifetime
		if config.LibDefaults.RenewLifetime == 0 {
			config.LibDefaults.RenewLifetime = defaultRenewLifetime
		}
	}
	config.LibDefaults.DNSLookupKDC = false
}
