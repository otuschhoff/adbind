package windowsinstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	ipv4MaskBits          = 32
	firewallProtoTCP      = int32(6)
	firewallProtoUDP      = int32(17)
	firewallDirIn         = int32(1)
	firewallActionAllow   = int32(1)
	firewallProfilesAll   = int32(0x7fffffff)
	firewallRuleDigestLen = 16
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
	slices.Sort(networks)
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
	if bits != ipv4MaskBits {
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
	if p == nil {
		return nil, errors.New("firewall plan requires an installation plan")
	}
	listeners := [...]struct {
		address             string
		enabled             bool
		port                int
		transports, clients []string
	}{
		{p.Settings.DNS.Address, p.Settings.DNS.Enabled, p.Settings.DNS.Port, p.Settings.DNS.Transports, p.Settings.DNS.AllowedClients},
		{p.Settings.Kerberos.Address, p.Settings.Kerberos.Enabled, p.Settings.Kerberos.Port, p.Settings.Kerberos.Transports, p.Settings.Kerberos.AllowedClients},
		{p.Settings.LDAP.Address, p.Settings.LDAP.Enabled, p.Settings.LDAP.Port, p.Settings.LDAP.Transports, p.Settings.LDAP.AllowedClients},
	}
	rules := make(map[string]firewallRule, len(listeners)*2)
	for _, listener := range listeners {
		address, err := netip.ParseAddr(listener.address)
		if err != nil {
			return nil, fmt.Errorf("parse firewall listener address: %w", err)
		}
		if !listener.enabled || address.IsLoopback() {
			continue
		}
		base, err := firewallRuleForListener(p, address, listener.port, listener.clients)
		if err != nil {
			return nil, err
		}
		for _, transport := range listener.transports {
			rule, err := namedFirewallRule(base, transport)
			if err != nil {
				return nil, err
			}
			rules[rule.Name] = rule
		}
	}
	return rules, nil
}

func namedFirewallRule(rule firewallRule, transport string) (firewallRule, error) {
	switch transport {
	case "tcp":
		rule.Protocol = firewallProtoTCP
	case "udp":
		rule.Protocol = firewallProtoUDP
	default:
		return firewallRule{}, errors.New("firewall supports only TCP and UDP")
	}
	body, err := json.Marshal(rule)
	if err != nil {
		return firewallRule{}, fmt.Errorf("encode firewall rule: %w", err)
	}
	rule.Name = rule.ServiceName + "-in-" + digest(body)[:firewallRuleDigestLen]
	return rule, nil
}

func firewallRuleForListener(p *Plan, address netip.Addr, port int, clients []string) (firewallRule, error) {
	if len(clients) == 0 {
		return firewallRule{}, errors.New("firewall requires explicit allowed-client networks for nonloopback listeners")
	}
	for _, network := range clients {
		prefix, err := netip.ParsePrefix(network)
		if err != nil || prefix.Bits() == 0 {
			return firewallRule{}, errors.New("firewall refuses malformed or unrestricted client networks")
		}
	}
	local := address.String()
	if address.IsUnspecified() {
		local = "*"
	}
	return firewallRule{
		Description: owner, Grouping: owner + ":" + p.Name,
		ApplicationName: filepath.Join(p.Paths.InstallDir, "adbind.exe"), ServiceName: p.Name,
		LocalAddresses: local, RemoteAddresses: strings.Join(clients, ","), LocalPorts: strconv.Itoa(port),
		Direction: firewallDirIn, Action: firewallActionAllow, Profiles: firewallProfilesAll, Enabled: true,
	}, nil
}
