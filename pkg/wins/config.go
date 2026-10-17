// Package wins owns bounded, explicitly configured NetBIOS name-service reads.
package wins

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

const (
	MaxPacket          = 8192
	MaxAddresses       = 16
	MaxNames           = 64
	MaxReverseNetworks = 16
	MaxQueryDuration   = 2 * time.Second
	nodeStatusPort     = 137
)

var (
	ErrInvalid     = errors.New("invalid NetBIOS query")
	ErrMalformed   = errors.New("invalid NetBIOS provider response")
	ErrNotFound    = errors.New("NetBIOS name-service result absent")
	ErrDenied      = errors.New("NetBIOS query target or source denied")
	ErrTooLarge    = errors.New("NetBIOS result exceeds bound")
	ErrUnavailable = errors.New("NetBIOS provider unavailable")
)

type Config struct {
	Server                 netip.AddrPort
	AllowedReverseNetworks []netip.Prefix
}

func unicast(address netip.Addr) bool {
	return address.Is4() && !address.IsUnspecified() && !address.IsMulticast() &&
		address != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func ValidateAddress(address netip.Addr) error {
	if !unicast(address) {
		return ErrInvalid
	}
	return nil
}

func ParseConfig(server string, networks []string) (Config, error) {
	address, err := netip.ParseAddrPort(server)
	if err != nil {
		return Config{}, fmt.Errorf("%w: server must be a literal IPv4 address and UDP port", ErrInvalid)
	}
	config := Config{Server: address}
	if len(networks) > MaxReverseNetworks {
		return Config{}, ErrTooLarge
	}
	for _, raw := range networks {
		network, err := netip.ParsePrefix(raw)
		if err != nil {
			return Config{}, fmt.Errorf("%w: reverse target network must be an IPv4 CIDR", ErrInvalid)
		}
		config.AllowedReverseNetworks = append(config.AllowedReverseNetworks, network)
	}
	return config, ValidateConfig(config)
}

func ValidateConfig(config Config) error {
	if !unicast(config.Server.Addr()) || config.Server.Port() == 0 {
		return fmt.Errorf("%w: server requires an explicit unicast IPv4 address and nonzero UDP port", ErrInvalid)
	}
	if len(config.AllowedReverseNetworks) == 0 || len(config.AllowedReverseNetworks) > MaxReverseNetworks {
		return fmt.Errorf("%w: one to %d explicit reverse IPv4 networks are required", ErrInvalid, MaxReverseNetworks)
	}
	seen := make(map[netip.Prefix]bool)
	for _, network := range config.AllowedReverseNetworks {
		if !network.IsValid() || !network.Addr().Is4() || network != network.Masked() || seen[network] {
			return fmt.Errorf("%w: reverse networks must be unique canonical IPv4 CIDRs", ErrInvalid)
		}
		seen[network] = true
	}
	return nil
}

func permits(networks []netip.Prefix, address netip.Addr) bool {
	return unicast(address) && slices.ContainsFunc(networks, func(network netip.Prefix) bool { return network.Contains(address) })
}
