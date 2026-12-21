// Package nssdb owns bounded directory-backed NSS database projections.
package nssdb

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

// MaxRecords is the maximum number of records accepted in an NSS projection.
const (
	MaxRecords   = directoryquery.MaxRecords
	MaxBytes     = directoryquery.MaxBytes
	MaxNameBytes = 1024

	recordNameOverheadBytes = 128
	addressOverheadBytes    = 64
	aliasOverheadBytes      = 32
)

var (
	// ErrTooLarge reports a projection that exceeds its configured capacity.
	ErrTooLarge = errors.New("NSS database exceeds capacity")
	// ErrInvalid reports a malformed or conflicting NSS database projection.
	ErrInvalid = errors.New("invalid NSS database projection")
)

// Service describes one protocol-specific IP service and its aliases.
type Service struct {
	Name     string
	Aliases  []string
	Port     uint16
	Protocol string
}

// Host describes a DNS-independent host name, aliases, and IP addresses.
type Host struct {
	Name      string
	Aliases   []string
	Addresses []netip.Addr
}

// Network describes an IPv4 network name, aliases, and address.
type Network struct {
	Name    string
	Aliases []string
	Address netip.Addr
}

// ValidName reports whether name fits the bounded NSS name policy.
func ValidName(name string) bool {
	if name == "" || len(name) > MaxNameBytes {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if c <= ' ' || c >= 127 || strings.ContainsRune(",()\\/@", rune(c)) {
			return false
		}
	}
	return true
}

func names(name string, aliases []string) ([]string, int, error) {
	if len(aliases) > MaxBytes/aliasOverheadBytes {
		return nil, 0, ErrTooLarge
	}
	if !ValidName(name) {
		return nil, 0, ErrInvalid
	}
	result := slices.Clone(aliases)
	seen := make(map[string]bool, 1+len(result))
	seen[strings.ToLower(name)] = true
	size := len(name) + recordNameOverheadBytes
	for _, alias := range result {
		key := strings.ToLower(alias)
		if !ValidName(alias) || seen[key] {
			return nil, 0, ErrInvalid
		}
		seen[key] = true
		size += len(alias) + aliasOverheadBytes
		if size > MaxBytes {
			return nil, 0, ErrTooLarge
		}
	}
	slices.Sort(result)
	return result, size, nil
}

// ValidateServices also rejects conflicting alias and port/protocol inverses.
func ValidateServices(records []Service) ([]Service, error) {
	if len(records) > MaxRecords {
		return nil, ErrTooLarge
	}
	result := make([]Service, len(records))
	keys := make(map[string]bool, len(records)*2)
	size := 0
	for i, record := range records {
		aliases, n, err := names(record.Name, record.Aliases)
		if err != nil {
			return nil, err
		}
		if !ValidName(record.Protocol) {
			return nil, ErrInvalid
		}
		record.Aliases = aliases
		record.Protocol = strings.ToLower(record.Protocol)
		size += n + len(record.Protocol)
		if size > MaxBytes {
			return nil, ErrTooLarge
		}
		if err := reserveServiceKeys(keys, record); err != nil {
			return nil, err
		}
		result[i] = record
	}
	slices.SortFunc(result, func(a, b Service) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return strings.Compare(a.Protocol, b.Protocol)
	})
	return result, nil
}

func reserveServiceNameKey(keys map[string]bool, name, protocol string) error {
	key := "name:" + strings.ToLower(name) + "/" + protocol
	if keys[key] {
		return fmt.Errorf("%w: service name/protocol collision", ErrInvalid)
	}
	keys[key] = true
	return nil
}

func reserveServiceKeys(keys map[string]bool, record Service) error {
	if err := reserveServiceNameKey(keys, record.Name, record.Protocol); err != nil {
		return err
	}
	for _, alias := range record.Aliases {
		if err := reserveServiceNameKey(keys, alias, record.Protocol); err != nil {
			return err
		}
	}
	key := fmt.Sprintf("port:%d/%s", record.Port, record.Protocol)
	if keys[key] {
		return fmt.Errorf("%w: service port/protocol collision", ErrInvalid)
	}
	keys[key] = true
	return nil
}

// ValidateHosts validates, clones, and sorts a complete host projection.
func ValidateHosts(records []Host) ([]Host, error) {
	if len(records) > MaxRecords {
		return nil, ErrTooLarge
	}
	result := make([]Host, len(records))
	keys := make(map[string]bool, len(records))
	addresses := make(map[netip.Addr]bool, len(records))
	size := 0
	for i, record := range records {
		aliases, n, err := names(record.Name, record.Aliases)
		if err != nil {
			return nil, err
		}
		if len(record.Addresses) == 0 {
			return nil, ErrInvalid
		}
		if len(record.Addresses) > MaxBytes/addressOverheadBytes {
			return nil, ErrTooLarge
		}
		record.Aliases = aliases
		record.Addresses = slices.Clone(record.Addresses)
		if err := reserveHostKeys(keys, addresses, record); err != nil {
			return nil, err
		}
		size += n + len(record.Addresses)*addressOverheadBytes
		if size > MaxBytes {
			return nil, ErrTooLarge
		}
		slices.SortFunc(record.Addresses, func(a, b netip.Addr) int { return a.Compare(b) })
		result[i] = record
	}
	slices.SortFunc(result, func(a, b Host) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

func reserveUniqueName(keys map[string]bool, name, kind string) error {
	key := strings.ToLower(name)
	if keys[key] {
		return fmt.Errorf("%w: %s name collision", ErrInvalid, kind)
	}
	keys[key] = true
	return nil
}

func reserveUniqueNames(keys map[string]bool, name string, aliases []string, kind string) error {
	if err := reserveUniqueName(keys, name, kind); err != nil {
		return err
	}
	for _, alias := range aliases {
		if err := reserveUniqueName(keys, alias, kind); err != nil {
			return err
		}
	}
	return nil
}

func reserveHostKeys(keys map[string]bool, addresses map[netip.Addr]bool, record Host) error {
	if err := reserveUniqueNames(keys, record.Name, record.Aliases, "host"); err != nil {
		return err
	}
	for _, address := range record.Addresses {
		if !address.IsValid() || address.Zone() != "" || addresses[address] {
			return fmt.Errorf("%w: host address collision or invalid address", ErrInvalid)
		}
		addresses[address] = true
	}
	return nil
}

// ValidateNetworks validates, clones, and sorts a complete IPv4 network projection.
func ValidateNetworks(records []Network) ([]Network, error) {
	if len(records) > MaxRecords {
		return nil, ErrTooLarge
	}
	result := make([]Network, len(records))
	keys := make(map[string]bool, len(records))
	addresses := make(map[netip.Addr]bool, len(records))
	size := 0
	for i, record := range records {
		aliases, n, err := names(record.Name, record.Aliases)
		if err != nil {
			return nil, err
		}
		if !record.Address.Is4() || addresses[record.Address] {
			return nil, ErrInvalid
		}
		addresses[record.Address] = true
		record.Aliases = aliases
		if err := reserveUniqueNames(keys, record.Name, aliases, "network"); err != nil {
			return nil, err
		}
		size += n + addressOverheadBytes
		if size > MaxBytes {
			return nil, ErrTooLarge
		}
		result[i] = record
	}
	slices.SortFunc(result, func(a, b Network) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

// ParseNetwork follows inet_network's decimal byte components, not CIDR or
// host-address expansion: "127" denotes n_net 127, not 127.0.0.0.
func ParseNetwork(value string) (netip.Addr, error) {
	if len(value) == 0 || len(value) > len("255.255.255.255") {
		return netip.Addr{}, ErrInvalid
	}
	var octets [4]byte
	count := 0
	for part := range strings.SplitSeq(value, ".") {
		if count >= len(octets) {
			return netip.Addr{}, ErrInvalid
		}
		n, err := strconv.ParseUint(part, 10, 8)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return netip.Addr{}, ErrInvalid
		}
		octets[count] = byte(n)
		count++
	}
	var result [4]byte
	copy(result[len(result)-count:], octets[:count])
	return netip.AddrFrom4(result), nil
}
