package adclient

import (
	"net"
	"strconv"

	"github.com/otuschhoff/adbind/ad/discovery"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

const (
	ldapSchemePrefix  = "ldap://"
	ldapsSchemePrefix = "ldaps://"
)

func (client *Client) ldapSessionOptions(
	endpoint discovery.Endpoint,
	singleUse *bool,
	connected func(address, peer string),
) adldap.Options {
	port := strconv.Itoa(int(endpoint.Port))
	addresses := make([]string, len(endpoint.Addresses))
	for index, address := range endpoint.Addresses {
		addresses[index] = net.JoinHostPort(address.String(), port)
	}
	scheme := ldapSchemePrefix
	if client.options.ExternalBind {
		scheme = ldapsSchemePrefix
	}
	return adldap.Options{
		Endpoint:          scheme + endpoint.Address(),
		Trust:             client.options.Trust,
		Protection:        client.options.Protection,
		Binder:            client.binder,
		ClientCertificate: client.options.ClientCertificate,
		ExternalBind:      client.options.ExternalBind,
		Hooks:             client.options.Hooks.WithComponent("ldap"),
		ReadProfile:       client.ReadProfile(),
		Dialer: addressDialer{
			addresses: addresses,
			dial:      client.options.DialContext,
			singleUse: singleUse,
			connected: connected,
		},
		PageSize:        0,
		MaxEntries:      0,
		MaxBytes:        0,
		EnableMutations: false,
	}
}
