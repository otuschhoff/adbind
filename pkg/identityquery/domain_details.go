package identityquery

import (
	"context"
	"errors"
	"fmt"
)

// DomainProperties holds the backend's Active Directory and native-mode flags.
type DomainProperties struct {
	NativeMode      bool
	ActiveDirectory bool
}

// DomainDetails combines directory identity and mode flags with the scope's
// configured primary-domain status.
type DomainDetails struct {
	DomainInfo
	DomainProperties
	Primary bool
}

type domainPropertiesBackend interface {
	GetDomainProperties() (DomainProperties, error)
}

// DomainDetails returns the selected domain's identity, mode, and primary
// status. It returns Unsupported if the backend cannot supply mode properties.
func (s *Service) DomainDetails(ctx context.Context, selector string) (DomainDetails, error) {
	var out queryResult[DomainDetails]
	err := out.execute(ctx, s, func(view session) (DomainDetails, error) {
		index, err := s.selectDomain(selector)
		if err != nil {
			return DomainDetails{}, err
		}
		info, err := s.domainInfo(view, index)
		if err != nil {
			return DomainDetails{}, err
		}
		provider, ok := view.backends[index].(domainPropertiesBackend)
		if !ok {
			return DomainDetails{}, failure(Unsupported, errors.New("domain properties provider is unavailable"))
		}
		properties, err := provider.GetDomainProperties()
		if err != nil {
			return DomainDetails{}, fmt.Errorf("read domain properties: %w", err)
		}
		return DomainDetails{DomainInfo: info, DomainProperties: properties, Primary: s.scopes[index].Primary}, nil
	})
	return out.value, err
}
