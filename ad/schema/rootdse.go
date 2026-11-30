// Package schema exposes LDAP attribute names without imposing read policy.
package schema

const (
	// RootDSEDefaultNamingContext names the server's default naming context.
	RootDSEDefaultNamingContext = "defaultNamingContext"
	// RootDSEConfigurationNamingContext names the forest configuration naming context.
	RootDSEConfigurationNamingContext = "configurationNamingContext"
	// RootDSERootDomainNamingContext names the forest root domain naming context.
	RootDSERootDomainNamingContext = "rootDomainNamingContext"
	// RootDSEDNSHostName names the directory server's DNS host name.
	RootDSEDNSHostName = "dnsHostName"
	// RootDSESupportedControl names the attribute listing supported LDAP control OIDs.
	RootDSESupportedControl = "supportedControl"
)
