package directory

import (
	"context"
	"fmt"
)

// DomainInspection aggregates best-effort RootDSE, domainDNS/NetBIOS metadata,
// and directory-registered domain controllers with sites from a single query
// session.
type DomainInspection struct {
	DomainDN       string
	RootDSE        RootDSEMetadata
	Metadata       DomainMetadata
	Controllers    []DomainController
	DomainLevel    string
	ForestLevel    string
	DCLevel        string
	RootDSEErr     error
	MetadataErr    error
	ControllersErr error
}

// FormatFunctionalLevel formats an AD functional-level integer string as
// "<Name> (<raw>)" when known, or returns the fallback name/raw unchanged.
func FormatFunctionalLevel(raw string) string {
	if raw == "" {
		return ""
	}
	name := FunctionalLevelName(raw)
	if name == "" || name == raw {
		return raw
	}
	if len(name) >= len("Unknown (") && name[:len("Unknown (")] == "Unknown (" {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, raw)
}

// InspectDomain performs best-effort RootDSE, domain metadata, and domain
// controller + site reads against q. Each sub-read records its own error so
// callers can log diagnostics and still render partial results.
func InspectDomain(ctx context.Context, q Querier, domainBase string) DomainInspection {
	out := DomainInspection{DomainDN: domainBase}
	rootDSE, rootErr := ReadRootDSEQuery(ctx, q)
	if rootErr == nil {
		out.RootDSE = rootDSE
		if rootDSE.DefaultNamingContext != "" {
			out.DomainDN = rootDSE.DefaultNamingContext
		}
		out.DomainLevel = FormatFunctionalLevel(rootDSE.DomainFunctionality)
		out.ForestLevel = FormatFunctionalLevel(rootDSE.ForestFunctionality)
		out.DCLevel = FormatFunctionalLevel(rootDSE.DomainControllerFunctionality)
	} else {
		out.RootDSEErr = rootErr
		rootDSE = RootDSEMetadata{DefaultNamingContext: out.DomainDN}
	}

	meta, metaErr := ReadDomainMetadataQuery(ctx, q, rootDSE)
	if metaErr == nil {
		out.Metadata = meta
	} else {
		out.MetadataErr = metaErr
	}

	dcs, dcErr := ListDomainControllersWithSitesQuery(ctx, q, out.DomainDN, out.RootDSE.ConfigurationNamingContext)
	if dcErr == nil {
		out.Controllers = dcs
	} else {
		out.ControllersErr = dcErr
	}
	return out
}
