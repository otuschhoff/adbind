package windowsjoin

import (
	"context"
	"errors"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func connectAuthority(ctx context.Context, appLogger *logging.Logger, p Plan, caFile, hostShort, hostDNS string, password []byte) (*ldapRemote, error) {
	trust, err := ldaptransport.NewTrust(appLogger, ldaptransport.Policy{CAFile: caFile})
	if err != nil {
		return nil, errors.New("provisioning TLS trust is unavailable")
	}
	tlsConfig, err := trust.TLSConfig(p.Server)
	if err != nil {
		return nil, errors.New("provisioning DC TLS identity is invalid")
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, raw, err := ldaptransport.Dial(bounded, "ldap://"+p.Server, tlsConfig, nil, nil)
	if err != nil {
		return nil, errors.New("provisioning verified StartTLS connection failed")
	}
	stop := netutil.CloseOnCancel(bounded, raw)
	defer stop()
	conn.SetTimeout(10 * time.Second)
	if err := conn.Bind(p.Authority, string(password)); err != nil || bounded.Err() != nil {
		return nil, errors.Join(errors.New("explicit delegated authority bind failed"), conn.Close())
	}
	return &ldapRemote{logger: appLogger, conn: conn, raw: raw, hostShort: hostShort, hostDNS: hostDNS}, nil
}
