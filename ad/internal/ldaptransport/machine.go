package ldaptransport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/otuschhoff/ldap/v3"
)

// MachineBind selects the SPN, protection, and context factory for a machine bind.
type MachineBind struct {
	SPN, Protection string
	Proxy           bool
	NewContext      func(context.Context, *tls.ConnectionState) (MachineClient, error)
}

// MachineClient owns one SASL security context.
type MachineClient interface {
	SealingClient
	ConfirmBind() error
}

// DialMachine runs native SASL only after verified TLS, or explicitly selects
// GSS-only sealing. No LDAP reader starts before machine negotiation completes.
func DialMachine(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind MachineBind) (*ldap.Conn, net.Conn, error) {
	if bind.NewContext == nil || bind.SPN == "" || (bind.Protection != protectionTLS && bind.Protection != protectionGSSSeal) {
		return nil, nil, &ProtectionError{Err: errors.New("machine LDAP requires an exact SPN, context factory and explicit protection")}
	}
	return dialProxy(ctx, server, trust, dialer, wrap, nil, bind.Proxy, &bind)
}

func validateMachineSPN(spn, host string) error {
	index := strings.LastIndexByte(spn, '@')
	if index <= 0 || index == len(spn)-1 || !strings.EqualFold(spn[:index], "ldap/"+strings.TrimSuffix(host, ".")) {
		return &ProtectionError{Host: host, Err: errors.New("machine LDAP SPN must identify the connected DC and target realm")}
	}
	return nil
}

func negotiateMachineBind(conn net.Conn, client MachineClient, spn, protection string) (_ net.Conn, err error) {
	transferred := false
	defer func() {
		if !transferred {
			err = errors.Join(err, client.DeleteSecContext())
		}
	}()
	if err = exchangeMachineTokens(conn, client, spn); err != nil {
		return nil, err
	}
	if protection == protectionTLS {
		transferred = true
		return &machineContextConn{Conn: handshakeTransport(conn), client: client}, nil
	}
	send, receive, err := client.SealLimits()
	if err != nil || send <= 0 || send > maxSASLFrame || receive <= 0 || receive > maxSASLFrame {
		return nil, errors.Join(err, errors.New("machine LDAP confidentiality limits are invalid"))
	}
	transferred = true
	return &sealedConn{Conn: handshakeTransport(conn), client: client, send: send, receive: receive}, nil
}

const maxMachineContextContinuations = 8

func exchangeMachineTokens(conn net.Conn, client MachineClient, spn string) error {
	output, more, err := client.InitSecContextWithOptions(spn, nil, []int{apOptionMutualRequired})
	if err != nil || !more || len(output) == 0 || len(output) > maxSASLFrame {
		clear(output)
		return errors.Join(err, errors.New("machine LDAP requires an initial mutual token"))
	}
	id := byte(1)
	for more {
		if id > maxMachineContextContinuations {
			return errors.New("machine LDAP exceeded the context continuation limit")
		}
		reply, exchangeErr := saslExchange(conn, id, output, ldapResultSASLInProg)
		clear(output)
		if exchangeErr != nil {
			return exchangeErr
		}
		output, more, err = client.InitSecContextWithOptions(spn, reply, []int{apOptionMutualRequired})
		clear(reply)
		if err != nil || len(output) > maxSASLFrame || (more && len(output) == 0) {
			clear(output)
			return errors.Join(err, errors.New("machine LDAP context continuation failed"))
		}
		id++
	}
	return finishMachineTokens(conn, client, id, output)
}

func finishMachineTokens(conn net.Conn, client MachineClient, id byte, output []byte) error {
	offer, err := saslExchange(conn, id, output, ldapResultSASLInProg)
	clear(output)
	if err != nil {
		return err
	}
	selection, err := client.NegotiateSaslAuth(offer, "")
	clear(offer)
	if err != nil {
		return err //nolint:wrapcheck // Preserve the exact negotiator failure for protection classification.
	}
	_, err = saslExchange(conn, id+1, selection, 0)
	clear(selection)
	if err != nil {
		return err
	}
	return client.ConfirmBind() //nolint:wrapcheck // Preserve the exact final binder error.
}

type machineContextConn struct {
	net.Conn
	client SealingClient
	once   sync.Once
	err    error
}

func (c *machineContextConn) Close() error {
	c.once.Do(func() { c.err = errors.Join(c.Conn.Close(), c.client.DeleteSecContext()) })
	return c.err
}
