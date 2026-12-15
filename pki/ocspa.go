package pki

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pki/internal/midl/uuid"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/oaut"
	ocspaclient "github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/ocspa/client"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/ocspa/iocspadmind/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dtyp"
)

// OCSPASession is an active MS-OCSPA DCOM session (IOCSPAdminD).
type OCSPASession struct {
	act    *dcomActivation
	client ocspaclient.Client
}

// OpenOCSPA activates CLSID_OCSPAdminD and binds IOCSPAdminD.
func OpenOCSPA(ctx context.Context, opts Options) (*OCSPASession, error) {
	// CLSID_OCSPAdminD: {6d5ad135-1730-4f19-a4eb-3f78e7c976bb} (MS-OCSPA section 2.1).
	clsid := dtyp.GUIDFromUUID(uuid.MustParse("6d5ad135-1730-4f19-a4eb-3f78e7c976bb"))
	act, err := openDCOM(ctx, opts, clsid, []*dcom.IID{iocspadmind.OCSPAdminDIID})
	if err != nil {
		return nil, err
	}

	cli, err := ocspaclient.NewClient(ctx, act.dcomConn, act.secOpts...)
	if err != nil {
		act.close(ctx)
		return nil, fmt.Errorf("bind OCSPA client: %w", err)
	}
	return &OCSPASession{act: act, client: cli}, nil
}

// Close closes the underlying DCOM connections.
func (s *OCSPASession) Close(ctx context.Context) {
	if s != nil && s.act != nil {
		s.act.close(ctx)
	}
}

// Host returns the target Online Responder hostname.
func (s *OCSPASession) Host() string { return s.act.host }

// Ping calls IOCSPAdminD::Ping.
func (s *OCSPASession) Ping(ctx context.Context) error {
	_, err := s.client.OCSPAdminD().IPID(ctx, s.act.ipids[0]).Ping(ctx, &iocspadmind.PingRequest{
		This: s.act.orpcThis(),
	})
	if err != nil {
		return fmt.Errorf("IOCSPAdminD::Ping: %w", err)
	}
	return nil
}

// GetMyRoles calls IOCSPAdminD::GetMyRoles.
func (s *OCSPASession) GetMyRoles(ctx context.Context) (int32, error) {
	resp, err := s.client.OCSPAdminD().IPID(ctx, s.act.ipids[0]).GetMyRoles(ctx, &iocspadmind.GetMyRolesRequest{
		This: s.act.orpcThis(),
	})
	if err != nil {
		return 0, fmt.Errorf("IOCSPAdminD::GetMyRoles: %w", err)
	}
	return resp.Roles, nil
}

// GetProperty calls IOCSPAdminD::GetOCSPProperty and formats the returned VARIANT.
func (s *OCSPASession) GetProperty(ctx context.Context, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("property name is required")
	}
	resp, err := s.client.OCSPAdminD().IPID(ctx, s.act.ipids[0]).GetOCSPProperty(ctx, &iocspadmind.GetOCSPPropertyRequest{
		This:      s.act.orpcThis(),
		EntryName: bstr(name),
	})
	if err != nil {
		return "", fmt.Errorf("IOCSPAdminD::GetOCSPProperty(%q): %w", name, err)
	}
	return formatVariantValue(resp.EntryValue), nil
}

// GetHashAlgorithms calls IOCSPAdminD::GetHashAlgorithms for a revocation configuration ID.
func (s *OCSPASession) GetHashAlgorithms(ctx context.Context, configID string) (string, error) {
	configID = strings.TrimSpace(configID)
	if configID == "" {
		return "", errors.New("revocation config ID is required")
	}
	resp, err := s.client.OCSPAdminD().IPID(ctx, s.act.ipids[0]).GetHashAlgorithms(ctx, &iocspadmind.GetHashAlgorithmsRequest{
		This: s.act.orpcThis(),
		CAID: bstr(configID),
	})
	if err != nil {
		return "", fmt.Errorf("IOCSPAdminD::GetHashAlgorithms(%q): %w", configID, err)
	}
	return formatVariantValue(resp.HashAlgorithms), nil
}

func bstr(s string) *oaut.String {
	if s == "" {
		return oaut.EmptyString()
	}
	return &oaut.String{Data: s}
}

func formatVariantValue(v *oaut.Variant) string {
	if v == nil || v.VarUnion == nil {
		return "<empty>"
	}
	val := v.VarUnion.GetValue()
	if val == nil {
		return "<empty>"
	}
	if x, ok := val.(*oaut.String); ok {
		if x == nil {
			return "<empty>"
		}
		return x.Data
	}
	return fmt.Sprintf("%+v", val)
}
