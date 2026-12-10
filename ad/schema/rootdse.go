// Package schema exposes LDAP attribute names without imposing read policy.
package schema

const (
	// RootDSEDefaultNamingContext names the server's default naming context.
	RootDSEDefaultNamingContext = "defaultNamingContext"
	// RootDSEConfigurationNamingContext names the forest configuration naming context.
	RootDSEConfigurationNamingContext = "configurationNamingContext"
	// RootDSERootDomainNamingContext names the forest root domain naming context.
	RootDSERootDomainNamingContext = "rootDomainNamingContext"
	// RootDSESchemaNamingContext names the forest schema naming context.
	RootDSESchemaNamingContext = "schemaNamingContext"
	// RootDSEDNSHostName names the directory server's DNS host name.
	RootDSEDNSHostName = "dnsHostName"
	// RootDSEServerName names the directory server's nTDSDSA/server DN.
	RootDSEServerName = "serverName"
	// RootDSEDomainFunctionality names the domain functional level integer string.
	RootDSEDomainFunctionality = "domainFunctionality"
	// RootDSEForestFunctionality names the forest functional level integer string.
	RootDSEForestFunctionality = "forestFunctionality"
	// RootDSEDomainControllerFunctionality names the DC functional level integer string.
	RootDSEDomainControllerFunctionality = "domainControllerFunctionality"
	// RootDSEIsGlobalCatalogReady names the boolean global catalog readiness flag.
	RootDSEIsGlobalCatalogReady = "isGlobalCatalogReady"
	// RootDSESupportedControl names the attribute listing supported LDAP control OIDs.
	RootDSESupportedControl = "supportedControl"
)
