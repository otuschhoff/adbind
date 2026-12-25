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

const (
	// CLSID_OCSPAdminD (MS-OCSPA section 2.1).
	clsidOCSPAdminD = "6d5ad135-1730-4f19-a4eb-3f78e7c976bb"
	emptyValueLabel = "<empty>"
)

// OCSPASession is an active MS-OCSPA DCOM session (IOCSPAdminD).
type OCSPASession struct {
	act    *dcomActivation
	client ocspaclient.Client
}

// OpenOCSPA activates CLSID_OCSPAdminD and binds IOCSPAdminD.
func OpenOCSPA(ctx context.Context, opts Options) (*OCSPASession, error) {
	clsid := dtyp.GUIDFromUUID(uuid.MustParse(clsidOCSPAdminD))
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
func (s *OCSPASession) Host() string {
	if s == nil || s.act == nil {
		return ""
	}
	return s.act.host
}

// Ping calls IOCSPAdminD::Ping.
func (s *OCSPASession) Ping(ctx context.Context) error {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return errors.New("OCSPA session is not initialized")
	}
	ctx = safeContext(ctx)
	_, err := s.client.OCSPAdminD().IPID(ctx, s.act.ipids[0]).Ping(ctx, &iocspadmind.PingRequest{
		This: &dcom.ORPCThis{Version: s.act.comVersion},
	})
	if err != nil {
		return fmt.Errorf("IOCSPAdminD::Ping: %w", err)
	}
	return nil
}

// GetMyRoles calls IOCSPAdminD::GetMyRoles.
func (s *OCSPASession) GetMyRoles(ctx context.Context) (int32, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return 0, errors.New("OCSPA session is not initialized")
	}
	ctx = safeContext(ctx)
	resp, err := s.client.OCSPAdminD().IPID(ctx, s.act.ipids[0]).GetMyRoles(ctx, &iocspadmind.GetMyRolesRequest{
		This: &dcom.ORPCThis{Version: s.act.comVersion},
	})
	if err != nil {
		return 0, fmt.Errorf("IOCSPAdminD::GetMyRoles: %w", err)
	}
	if resp == nil {
		return 0, errors.New("IOCSPAdminD::GetMyRoles returned nil response")
	}
	return resp.Roles, nil
}

// GetProperty calls IOCSPAdminD::GetOCSPProperty and formats the returned VARIANT.
func (s *OCSPASession) GetProperty(ctx context.Context, name string) (string, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return "", errors.New("OCSPA session is not initialized")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("property name is required")
	}
	ctx = safeContext(ctx)
	resp, err := s.client.OCSPAdminD().IPID(ctx, s.act.ipids[0]).GetOCSPProperty(ctx, &iocspadmind.GetOCSPPropertyRequest{
		This:      &dcom.ORPCThis{Version: s.act.comVersion},
		EntryName: &oaut.String{Data: name},
	})
	if err != nil {
		return "", fmt.Errorf("IOCSPAdminD::GetOCSPProperty(%q): %w", name, err)
	}
	if resp == nil {
		return "", fmt.Errorf("IOCSPAdminD::GetOCSPProperty(%q) returned nil response", name)
	}
	return formatVariantValue(resp.EntryValue), nil
}

// GetHashAlgorithms calls IOCSPAdminD::GetHashAlgorithms for a revocation configuration ID.
func (s *OCSPASession) GetHashAlgorithms(ctx context.Context, configID string) (string, error) {
	if s == nil || s.act == nil || s.client == nil || len(s.act.ipids) < 1 {
		return "", errors.New("OCSPA session is not initialized")
	}
	configID = strings.TrimSpace(configID)
	if configID == "" {
		return "", errors.New("revocation config ID is required")
	}
	ctx = safeContext(ctx)
	resp, err := s.client.OCSPAdminD().IPID(ctx, s.act.ipids[0]).GetHashAlgorithms(ctx, &iocspadmind.GetHashAlgorithmsRequest{
		This: &dcom.ORPCThis{Version: s.act.comVersion},
		CAID: &oaut.String{Data: configID},
	})
	if err != nil {
		return "", fmt.Errorf("IOCSPAdminD::GetHashAlgorithms(%q): %w", configID, err)
	}
	if resp == nil {
		return "", fmt.Errorf("IOCSPAdminD::GetHashAlgorithms(%q) returned nil response", configID)
	}
	return formatVariantValue(resp.HashAlgorithms), nil
}

func formatVariantValue(v *oaut.Variant) string {
	if v == nil || v.VarUnion == nil {
		return emptyValueLabel
	}
	val := v.VarUnion.GetValue()
	if val == nil {
		return emptyValueLabel
	}
	if x, ok := val.(*oaut.String); ok {
		if x == nil {
			return emptyValueLabel
		}
		return x.Data
	}
	return fmt.Sprintf("%+v", val)
}
