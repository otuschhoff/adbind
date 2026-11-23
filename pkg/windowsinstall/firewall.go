package windowsinstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func canonicalFirewallAddresses(value string) (string, error) {
	var networks []string
	for part := range strings.SplitSeq(value, ",") {
		part = strings.TrimSpace(part)
		if part == "*" {
			networks = append(networks, part)
			continue
		}
		if address, err := netip.ParseAddr(part); err == nil {
			networks = append(networks, netip.PrefixFrom(address, address.BitLen()).String())
			continue
		}
		prefix, err := nativeFirewallPrefix(part)
		if err != nil {
			return "", err
		}
		networks = append(networks, prefix.Masked().String())
	}
	sort.Strings(networks)
	return strings.Join(networks, ","), nil
}

func nativeFirewallPrefix(part string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(part); err == nil {
		return prefix, nil
	}
	addressText, maskText, found := strings.Cut(part, "/")
	address, err := netip.ParseAddr(addressText)
	mask := net.ParseIP(maskText).To4()
	if !found || err != nil || !address.Is4() || mask == nil {
		return netip.Prefix{}, errors.New("invalid native firewall address restriction")
	}
	ones, bits := net.IPMask(mask).Size()
	if bits != 32 {
		return netip.Prefix{}, errors.New("noncontiguous native firewall address mask")
	}
	return netip.PrefixFrom(address, ones), nil
}

type firewallRule struct {
	Name, Description, Grouping, ApplicationName, ServiceName string
	LocalAddresses, RemoteAddresses, LocalPorts               string
	Protocol, Direction, Action, Profiles                     int32
	Enabled                                                   bool
}

func firewallPlan(p *Plan) (map[string]firewallRule, error) {
	rules := make(map[string]firewallRule)
	for _, listener := range []struct {
		address             string
		enabled             bool
		port                int
		transports, clients []string
	}{
		{p.Settings.DNS.Address, p.Settings.DNS.Enabled, p.Settings.DNS.Port, p.Settings.DNS.Transports, p.Settings.DNS.AllowedClients},
		{p.Settings.Kerberos.Address, p.Settings.Kerberos.Enabled, p.Settings.Kerberos.Port, p.Settings.Kerberos.Transports, p.Settings.Kerberos.AllowedClients},
		{p.Settings.LDAP.Address, p.Settings.LDAP.Enabled, p.Settings.LDAP.Port, p.Settings.LDAP.Transports, p.Settings.LDAP.AllowedClients},
	} {
		address, err := netip.ParseAddr(listener.address)
		if err != nil {
			return nil, fmt.Errorf("parse firewall listener address: %w", err)
		}
		if !listener.enabled || address.IsLoopback() {
			continue
		}
		if len(listener.clients) == 0 {
			return nil, errors.New("firewall requires explicit allowed-client networks for nonloopback listeners")
		}
		for _, network := range listener.clients {
			prefix, err := netip.ParsePrefix(network)
			if err != nil || prefix.Bits() == 0 {
				return nil, errors.New("firewall refuses malformed or unrestricted client networks")
			}
		}
		local := address.String()
		if address.IsUnspecified() {
			local = "*"
		}
		for _, transport := range listener.transports {
			protocol := int32(6)
			if transport == "udp" {
				protocol = 17
			} else if transport != "tcp" {
				return nil, errors.New("firewall supports only TCP and UDP")
			}
			rule := firewallRule{
				Description: owner, Grouping: owner + ":" + p.Name,
				ApplicationName: filepath.Join(p.Paths.InstallDir, "adbind.exe"), ServiceName: p.Name,
				LocalAddresses: local, RemoteAddresses: strings.Join(listener.clients, ","), LocalPorts: strconv.Itoa(listener.port),
				Protocol: protocol, Direction: 1, Action: 1, Profiles: 0x7fffffff, Enabled: true,
			}
			body, err := json.Marshal(rule)
			if err != nil {
				return nil, fmt.Errorf("encode firewall rule: %w", err)
			}
			rule.Name = p.Name + "-in-" + digest(body)[:16]
			rules[rule.Name] = rule
		}
	}
	return rules, nil
}
