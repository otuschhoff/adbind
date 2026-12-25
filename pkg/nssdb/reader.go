package nssdb

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

const (
	aliasAttribute = "msSFU30Aliases"
	aliasOID       = "1.2.840.113556.1.6.18.1.323"
)

func profile(class, oid string, attributes map[string]string) directoryquery.Profile {
	attributes[aliasAttribute] = aliasOID
	return directoryquery.Profile{Class: class, ClassOID: oid, Attributes: attributes}
}

func serviceProfile() directoryquery.Profile {
	return profile("ipService", "1.3.6.1.1.1.2.3", map[string]string{
		"ipServicePort":     "1.3.6.1.1.1.1.15",
		"ipServiceProtocol": "1.3.6.1.1.1.1.16",
	})
}

func hostProfile() directoryquery.Profile {
	return directoryquery.Profile{
		Class: "ipHost", ClassOID: "1.3.6.1.1.1.2.6", PublishedAttribute: "ipHostNumber",
		Attributes: map[string]string{"ipHostNumber": "1.3.6.1.1.1.1.19", aliasAttribute: aliasOID},
	}
}

func networkProfile() directoryquery.Profile {
	return profile("ipNetwork", "1.3.6.1.1.1.2.7", map[string]string{"ipNetworkNumber": "1.3.6.1.1.1.1.20"})
}

func entryNames(entry *ldap.Entry) (string, []string, error) {
	if entry == nil {
		return "", nil, ErrInvalid
	}
	name, err := ldapattr.SingleAttribute(entry, "cn")
	if err != nil {
		return "", nil, fmt.Errorf("read directory record name: %w", err)
	}
	aliases, _, err := names(name, entry.GetEqualFoldAttributeValues(aliasAttribute))
	return name, aliases, err
}

// ReadServices reads and validates all services beneath base from one protected census.
func ReadServices(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string) ([]Service, error) {
	groups, err := directoryquery.Read(ctx, appLogger, session, base, serviceProfile(), projectServiceEntry)
	if err != nil {
		return nil, fmt.Errorf("read directory service census: %w", err)
	}
	total := 0
	for _, group := range groups {
		if len(group) > MaxRecords-total {
			return nil, ErrTooLarge
		}
		total += len(group)
	}
	result := make([]Service, 0, total)
	for _, group := range groups {
		result = append(result, group...)
	}
	return ValidateServices(result)
}

func projectServiceEntry(entry *ldap.Entry) ([]Service, error) {
	name, aliases, err := entryNames(entry)
	if err != nil {
		return nil, err
	}
	text, err := ldapattr.SingleAttribute(entry, "ipServicePort")
	if err != nil {
		return nil, fmt.Errorf("read directory service port: %w", err)
	}
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil || text != strconv.FormatUint(port, 10) {
		return nil, ErrInvalid
	}
	protocols := entry.GetEqualFoldAttributeValues("ipServiceProtocol")
	if len(protocols) == 0 {
		return nil, ErrInvalid
	}
	if len(protocols) > MaxRecords {
		return nil, ErrTooLarge
	}
	result := make([]Service, 0, len(protocols))
	for _, protocol := range protocols {
		result = append(result, Service{Name: name, Aliases: aliases, Port: uint16(port), Protocol: protocol})
	}
	// Full cross-entry validation and deduplication run once in ReadServices.
	return result, nil
}

// ReadHosts reads and validates all hosts beneath base from one protected census.
func ReadHosts(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string) ([]Host, error) {
	records, err := directoryquery.Read(ctx, appLogger, session, base, hostProfile(), func(entry *ldap.Entry) (Host, error) {
		name, aliases, err := entryNames(entry)
		if err != nil {
			return Host{}, err
		}
		rawAddresses := entry.GetEqualFoldAttributeValues("ipHostNumber")
		record := Host{Name: name, Aliases: aliases, Addresses: make([]netip.Addr, 0, len(rawAddresses))}
		for _, value := range rawAddresses {
			address, err := netip.ParseAddr(value)
			if err != nil || address.Zone() != "" {
				return Host{}, ErrInvalid
			}
			record.Addresses = append(record.Addresses, address)
		}
		slices.SortFunc(record.Addresses, netip.Addr.Compare)
		return record, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read directory host census: %w", err)
	}
	return ValidateHosts(records)
}

// ReadNetworks reads and validates all networks beneath base from one protected census.
func ReadNetworks(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string) ([]Network, error) {
	records, err := directoryquery.Read(ctx, appLogger, session, base, networkProfile(), func(entry *ldap.Entry) (Network, error) {
		name, aliases, err := entryNames(entry)
		if err != nil {
			return Network{}, err
		}
		text, err := ldapattr.SingleAttribute(entry, "ipNetworkNumber")
		if err != nil {
			return Network{}, fmt.Errorf("read directory network number: %w", err)
		}
		address, err := ParseNetwork(strings.TrimSpace(text))
		if err != nil || strings.TrimSpace(text) != text {
			return Network{}, ErrInvalid
		}
		return Network{Name: name, Aliases: aliases, Address: address}, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read directory network census: %w", err)
	}
	return ValidateNetworks(records)
}
