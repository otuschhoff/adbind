package pki

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pki/internal/msrpc/xcep"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
)

// XCEPOptions configures an MS-XCEP GetPolicies query.
type XCEPOptions struct {
	Timeout    time.Duration
	TLSConfig  *tls.Config
	SPN        string
	PolicyOIDs []string
}

// XCEPCAURI describes a single enrollment URI published by an XCEP CA.
type XCEPCAURI struct {
	ClientAuth string
	URI        string
}

// XCEPCA describes a CA returned by MS-XCEP GetPolicies.
type XCEPCA struct {
	CAReferenceID    int
	EnrollPermission bool
	URIs             []XCEPCAURI
}

// XCEPPolicy describes a certificate enrollment policy returned by MS-XCEP GetPolicies.
type XCEPPolicy struct {
	CommonName            string
	GeneralFlags          uint32
	PolicySchema          int
	MajorRevision         int
	MinorRevision         int
	HasRevision           bool
	ValidityPeriodSeconds uint64
	MinimalKeyLength      int
	Enroll                bool
	AutoEnroll            bool
	OID                   string
}

// XCEPResponse holds the decoded response from MS-XCEP GetPolicies.
type XCEPResponse struct {
	PolicyFriendlyName string
	NextUpdateHours    int
	CAs                []XCEPCA
	Policies           []XCEPPolicy
}

// GetXCEPPolicies queries an MS-XCEP SOAP endpoint and returns decoded CAs and policies.
func GetXCEPPolicies(ctx context.Context, endpointURL string, krb *krbclient.Client, opts XCEPOptions) (*XCEPResponse, error) {
	var clientOpts []xcep.Option
	if opts.Timeout > 0 {
		clientOpts = append(clientOpts, xcep.WithTimeout(opts.Timeout))
	} else {
		clientOpts = append(clientOpts, xcep.WithTimeout(DefaultTimeout))
	}
	if opts.TLSConfig != nil {
		clientOpts = append(clientOpts, xcep.WithTLSConfig(opts.TLSConfig))
	}
	if opts.SPN != "" {
		clientOpts = append(clientOpts, xcep.WithSPN(opts.SPN))
	}

	cli, err := xcep.NewClient(endpointURL, krb, clientOpts...)
	if err != nil {
		return nil, fmt.Errorf("create XCEP client: %w", err)
	}
	resp, err := cli.GetPolicies(ctx, xcep.GetPoliciesRequest{PolicyOIDs: opts.PolicyOIDs})
	if err != nil {
		return nil, fmt.Errorf("XCEP GetPolicies: %w", err)
	}
	if resp == nil {
		return nil, errors.New("XCEP GetPolicies returned empty response")
	}

	return convertXCEPResponse(resp), nil
}

func convertXCEPResponse(resp *xcep.GetPoliciesResponse) *XCEPResponse {
	out := &XCEPResponse{
		PolicyFriendlyName: resp.PolicyFriendlyName,
		NextUpdateHours:    resp.NextUpdateHours,
		CAs:                make([]XCEPCA, 0, len(resp.CAs)),
		Policies:           make([]XCEPPolicy, 0, len(resp.Policies)),
	}
	for _, ca := range resp.CAs {
		uris := make([]XCEPCAURI, 0, len(ca.URIs))
		for _, u := range ca.URIs {
			uris = append(uris, XCEPCAURI{ClientAuth: u.ClientAuthName(), URI: u.URI})
		}
		out.CAs = append(out.CAs, XCEPCA{
			CAReferenceID:    ca.CAReferenceID,
			EnrollPermission: ca.EnrollPermission,
			URIs:             uris,
		})
	}

	oidMap := resp.OIDMap()
	for _, pol := range resp.Policies {
		out.Policies = append(out.Policies, convertXCEPPolicy(pol, oidMap))
	}
	return out
}

func convertXCEPPolicy(pol xcep.CertificatePolicy, oidMap map[int]xcep.OID) XCEPPolicy {
	attrs := pol.Attributes
	item := XCEPPolicy{
		CommonName:   attrs.CommonName,
		GeneralFlags: attrs.GeneralFlags,
		PolicySchema: attrs.PolicySchema,
		OID:          oidMap[pol.PolicyOIDReference].Value,
	}
	if attrs.Revision != nil {
		item.HasRevision = true
		item.MajorRevision = attrs.Revision.MajorRevision
		item.MinorRevision = attrs.Revision.MinorRevision
	}
	if attrs.CertificateValidity != nil {
		item.ValidityPeriodSeconds = attrs.CertificateValidity.ValidityPeriodSeconds
	}
	if attrs.PrivateKeyAttributes != nil {
		item.MinimalKeyLength = attrs.PrivateKeyAttributes.MinimalKeyLength
	}
	if attrs.Permission != nil {
		item.Enroll = attrs.Permission.Enroll
		item.AutoEnroll = attrs.Permission.AutoEnroll
	}
	return item
}
