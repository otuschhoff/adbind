// Package xcep implements a client for the Microsoft X.509 Certificate
// Enrollment Policy Protocol ([MS-XCEP], SOAP 1.2 over HTTPS).
package xcep

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

const (
	// ActionGetPolicies is the WS-Addressing Action URI for MS-XCEP GetPolicies.
	ActionGetPolicies = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPolicies"

	nsSOAP       = "http://www.w3.org/2003/05/soap-envelope"
	nsAddressing = "http://www.w3.org/2005/08/addressing"
	nsXCEP       = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"
	nsXSI        = "http://www.w3.org/2001/XMLSchema-instance"

	soapContentType    = "application/soap+xml; charset=utf-8"
	maxResponseBytes   = 16 << 20
	maxErrorSnippetLen = 512
	envelopeInitCap    = 1024
	defaultTimeout     = 15 * time.Second
)

// MS-XCEP clientAuthentication values (section 3.1.4.1.3.16).
const (
	ClientAuthAnonymous        = 1
	ClientAuthKerberos         = 2
	ClientAuthUsernamePassword = 4
	ClientAuthCertificate      = 8
)

// Client calls MS-XCEP GetPolicies over SOAP 1.2 / HTTPS.
type Client struct {
	endpoint   string
	krbClient  *client.Client
	spn        string
	httpClient *http.Client
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient supplies a custom *http.Client (with explicit timeout/TLS).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		c.httpClient = hc
	}
}

// WithSPN overrides the Kerberos SPN used for HTTP Negotiate authentication.
func WithSPN(spn string) Option {
	return func(c *Client) {
		c.spn = spn
	}
}

func cloneDefaultTransport() *http.Transport {
	if tr, ok := http.DefaultTransport.(*http.Transport); ok && tr != nil {
		return tr.Clone()
	}
	return &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// WithTLSConfig configures TLS on the default HTTP transport, enforcing TLS 1.2+.
func WithTLSConfig(cfg *tls.Config) Option {
	return func(c *Client) {
		if c.httpClient == nil {
			c.httpClient = &http.Client{Timeout: defaultTimeout}
		}
		tr, ok := c.httpClient.Transport.(*http.Transport)
		if !ok || tr == nil {
			tr = cloneDefaultTransport()
			c.httpClient.Transport = tr
		}
		if cfg != nil {
			cloned := cfg.Clone()
			if cloned.MinVersion < tls.VersionTLS12 {
				cloned.MinVersion = tls.VersionTLS12
			}
			tr.TLSClientConfig = cloned
		} else {
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
	}
}

// WithTimeout sets the HTTP client timeout (non-positive values fall back to defaultTimeout).
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if c.httpClient == nil {
			c.httpClient = &http.Client{}
		}
		if d <= 0 {
			d = defaultTimeout
		}
		c.httpClient.Timeout = d
	}
}

// NewClient creates an MS-XCEP client for an HTTPS endpoint. If krbClient is
// non-nil, requests authenticate with HTTP Negotiate (Kerberos SPNEGO) via gokrb5/v9.
func NewClient(endpoint string, krbClient *client.Client, opts ...Option) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("xcep: invalid endpoint URL %q", endpoint)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("xcep: endpoint URL %q must use https scheme", endpoint)
	}
	if u.User != nil {
		return nil, fmt.Errorf("xcep: endpoint URL %q must not contain userinfo", endpoint)
	}
	tr := cloneDefaultTransport()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else if tr.TLSClientConfig.MinVersion == 0 {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	c := &Client{
		endpoint:  u.String(),
		krbClient: krbClient,
		httpClient: &http.Client{
			Timeout:   defaultTimeout,
			Transport: tr,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// GetPoliciesRequest controls optional MS-XCEP GetPolicies request filters.
type GetPoliciesRequest struct {
	PreferredLanguage string
	PolicyOIDs        []string
	ClientVersion     int
	ServerVersion     int
}

// GetPoliciesResponse holds the decoded MS-XCEP GetPoliciesResponse payload.
type GetPoliciesResponse struct {
	PolicyID           string
	PolicyFriendlyName string
	NextUpdateHours    int
	PoliciesNotChanged bool
	Policies           []CertificatePolicy
	CAs                []CA
	OIDs               []OID
}

// OID maps an MS-XCEP oIDReferenceID to its dotted OID string and name.
type OID struct {
	Value       string `xml:"value"`
	Group       int    `xml:"group"`
	ReferenceID int    `xml:"oIDReferenceID"`
	DefaultName string `xml:"defaultName"`
}

// CA represents a Certification Authority entry returned by MS-XCEP.
type CA struct {
	URIs                  []CAURI `xml:"uris>cAURI"`
	CertificateBase64     string  `xml:"certificate"`
	EnrollOnBehalfOfAllow bool    `xml:"enrollOnBehalfOfAllowed"`
	CAReferenceID         int     `xml:"cAReferenceID"`
	EnrollPermission      bool    `xml:"enrollPermission"`
}

// CertificateDER decodes the base64-encoded CA certificate.
func (ca CA) CertificateDER() ([]byte, error) {
	trimmed := strings.TrimSpace(ca.CertificateBase64)
	if trimmed == "" {
		return nil, nil
	}
	if strings.ContainsAny(trimmed, " \t") {
		trimmed = strings.Join(strings.Fields(trimmed), "")
	}
	return base64.StdEncoding.DecodeString(trimmed)
}

// CAURI describes an enrollment endpoint URI advertised for a CA.
type CAURI struct {
	ClientAuthentication int    `xml:"clientAuthentication"`
	URI                  string `xml:"uri"`
	Priority             int    `xml:"priority"`
	RenewalOnly          bool   `xml:"renewalOnly"`
}

// ClientAuthName returns a human-readable MS-XCEP clientAuthentication name.
func (u CAURI) ClientAuthName() string {
	switch u.ClientAuthentication {
	case ClientAuthAnonymous:
		return "Anonymous"
	case ClientAuthKerberos:
		return "Kerberos"
	case ClientAuthUsernamePassword:
		return "UsernamePassword"
	case ClientAuthCertificate:
		return "Certificate"
	default:
		return fmt.Sprintf("0x%x", u.ClientAuthentication)
	}
}

// CertificatePolicy represents a single certificate enrollment policy/template.
type CertificatePolicy struct {
	PolicyOIDReference int              `xml:"policyOIDReference"`
	CAReferences       []int            `xml:"cAs>cAReference"`
	Attributes         PolicyAttributes `xml:"attributes"`
}

// PolicyAttributes contains MS-XCEP template attributes.
type PolicyAttributes struct {
	CommonName                string               `xml:"commonName"`
	PolicySchema              int                  `xml:"policySchema"`
	CertificateValidity       *CertificateValidity `xml:"certificateValidity"`
	Permission                *EnrollmentPerm      `xml:"permission"`
	PrivateKeyAttributes      *PrivateKeyAttrs     `xml:"privateKeyAttributes"`
	Revision                  *Revision            `xml:"revision"`
	HashAlgorithmOIDReference int                  `xml:"hashAlgorithmOIDReference"`
	EnrollmentFlags           uint32               `xml:"enrollmentFlags"`
	GeneralFlags              uint32               `xml:"generalFlags"`
	PrivateKeyFlags           uint32               `xml:"privateKeyFlags"`
	SubjectNameFlags          uint32               `xml:"subjectNameFlags"`
	SupersededPolicies        []string             `xml:"supersededPolicies>commonName"`
	Extensions                []Extension          `xml:"extensions>extension"`
}

// CertificateValidity holds validity and renewal durations in seconds.
type CertificateValidity struct {
	ValidityPeriodSeconds uint64 `xml:"validityPeriodSeconds"`
	RenewalPeriodSeconds  uint64 `xml:"renewalPeriodSeconds"`
}

// EnrollmentPerm describes whether the caller can enroll/auto-enroll.
type EnrollmentPerm struct {
	Enroll     bool `xml:"enroll"`
	AutoEnroll bool `xml:"autoEnroll"`
}

// PrivateKeyAttrs describes key algorithm and minimum length requirements.
type PrivateKeyAttrs struct {
	MinimalKeyLength      int      `xml:"minimalKeyLength"`
	KeySpec               int      `xml:"keySpec"`
	KeyUsageProperty      int      `xml:"keyUsageProperty"`
	AlgorithmOIDReference int      `xml:"algorithmOIDReference"`
	CryptoProviders       []string `xml:"cryptoProviders>provider"`
}

// Revision holds major and minor template revision numbers.
type Revision struct {
	MajorRevision int `xml:"majorRevision"`
	MinorRevision int `xml:"minorRevision"`
}

// Extension holds an X.509 extension advertised by the policy.
type Extension struct {
	OIDReference int    `xml:"oIDReference"`
	Critical     bool   `xml:"critical"`
	RawValue     string `xml:"rawValue"`
}

// OIDMap returns a lookup map from oIDReferenceID to OID.
func (r *GetPoliciesResponse) OIDMap() map[int]OID {
	if r == nil {
		return nil
	}
	m := make(map[int]OID, len(r.OIDs))
	for _, o := range r.OIDs {
		m[o.ReferenceID] = o
	}
	return m
}

// CAMap returns a lookup map from cAReferenceID to CA.
func (r *GetPoliciesResponse) CAMap() map[int]CA {
	if r == nil {
		return nil
	}
	m := make(map[int]CA, len(r.CAs))
	for _, ca := range r.CAs {
		m[ca.CAReferenceID] = ca
	}
	return m
}

// GetPolicies invokes MS-XCEP IPolicy::GetPolicies and decodes the response.
func (c *Client) GetPolicies(ctx context.Context, req GetPoliciesRequest) (*GetPoliciesResponse, error) {
	if c == nil || c.httpClient == nil {
		return nil, errors.New("xcep: client is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	body, err := BuildGetPoliciesEnvelope(c.endpoint, req)
	if err != nil {
		return nil, fmt.Errorf("xcep: build SOAP request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("xcep: build HTTP request: %w", err)
	}
	httpReq.Header.Set("Content-Type", soapContentType)

	var resp *http.Response
	if c.krbClient != nil {
		spnegoClient := spnego.NewClient(c.krbClient, c.httpClient, c.spn)
		resp, err = spnegoClient.Do(httpReq)
	} else {
		resp, err = c.httpClient.Do(httpReq)
	}
	if err != nil {
		return nil, fmt.Errorf("xcep: POST %s: %w", c.endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("xcep: read response: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return nil, fmt.Errorf("xcep: response exceeded %d bytes", maxResponseBytes)
	}

	if resp.StatusCode != http.StatusOK {
		if faultErr := parseSOAPFault(raw); faultErr != nil {
			return nil, fmt.Errorf("xcep: HTTP %d: %w", resp.StatusCode, faultErr)
		}
		snippet := strings.TrimSpace(string(raw))
		if len(snippet) > maxErrorSnippetLen {
			snippet = snippet[:maxErrorSnippetLen] + "...(truncated)"
		}
		return nil, fmt.Errorf("xcep: HTTP %d: %s", resp.StatusCode, snippet)
	}

	return ParseGetPoliciesResponse(raw)
}

func writeEscapedElement(buf *bytes.Buffer, openTag, closeTag, text string) error {
	buf.WriteString(openTag)
	if err := xml.EscapeText(buf, []byte(text)); err != nil {
		return err
	}
	buf.WriteString(closeTag)
	return nil
}

// BuildGetPoliciesEnvelope builds the SOAP 1.2 XML request for MS-XCEP GetPolicies.
func BuildGetPoliciesEnvelope(endpoint string, req GetPoliciesRequest) ([]byte, error) {
	msgID, err := randomUUIDURN()
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	buf.Grow(envelopeInitCap)
	buf.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	buf.WriteString(`<s:Envelope xmlns:s="` + nsSOAP + `" xmlns:a="` + nsAddressing + `" xmlns:xsi="` + nsXSI + `">`)
	buf.WriteString(`<s:Header>`)
	buf.WriteString(`<a:Action s:mustUnderstand="1">` + ActionGetPolicies + `</a:Action>`)
	buf.WriteString(`<a:MessageID>` + msgID + `</a:MessageID>`)
	if err := writeEscapedElement(&buf, `<a:To s:mustUnderstand="1">`, `</a:To>`, endpoint); err != nil {
		return nil, err
	}
	buf.WriteString(`</s:Header>`)
	buf.WriteString(`<s:Body>`)
	buf.WriteString(`<GetPolicies xmlns="` + nsXCEP + `">`)
	buf.WriteString(`<client>`)
	buf.WriteString(`<lastUpdate xsi:nil="true"/>`)
	if strings.TrimSpace(req.PreferredLanguage) != "" {
		if err := writeEscapedElement(&buf, `<preferredLanguage>`, `</preferredLanguage>`, req.PreferredLanguage); err != nil {
			return nil, err
		}
	} else {
		buf.WriteString(`<preferredLanguage xsi:nil="true"/>`)
	}
	buf.WriteString(`</client>`)

	if len(req.PolicyOIDs) == 0 && req.ClientVersion == 0 && req.ServerVersion == 0 {
		buf.WriteString(`<requestFilter xsi:nil="true"/>`)
	} else {
		buf.WriteString(`<requestFilter>`)
		if len(req.PolicyOIDs) > 0 {
			buf.WriteString(`<policyOIDs>`)
			for _, oid := range req.PolicyOIDs {
				if err := writeEscapedElement(&buf, `<oid>`, `</oid>`, oid); err != nil {
					return nil, err
				}
			}
			buf.WriteString(`</policyOIDs>`)
		} else {
			buf.WriteString(`<policyOIDs xsi:nil="true"/>`)
		}
		if req.ClientVersion > 0 {
			fmt.Fprintf(&buf, `<clientVersion>%d</clientVersion>`, req.ClientVersion)
		} else {
			buf.WriteString(`<clientVersion xsi:nil="true"/>`)
		}
		if req.ServerVersion > 0 {
			fmt.Fprintf(&buf, `<serverVersion>%d</serverVersion>`, req.ServerVersion)
		} else {
			buf.WriteString(`<serverVersion xsi:nil="true"/>`)
		}
		buf.WriteString(`</requestFilter>`)
	}

	buf.WriteString(`</GetPolicies>`)
	buf.WriteString(`</s:Body>`)
	buf.WriteString(`</s:Envelope>`)
	return buf.Bytes(), nil
}

type soapResponseEnvelope struct {
	XMLName xml.Name `xml:"Envelope"`
	Body    struct {
		Fault               *soapFault          `xml:"Fault"`
		GetPoliciesResponse *wirePoliciesResult `xml:"GetPoliciesResponse"`
	} `xml:"Body"`
}

type soapFault struct {
	Code struct {
		Value   string `xml:"Value"`
		Subcode struct {
			Value string `xml:"Value"`
		} `xml:"Subcode"`
	} `xml:"Code"`
	Reason struct {
		Text []string `xml:"Text"`
	} `xml:"Reason"`
}

type wirePoliciesResult struct {
	Response struct {
		PolicyID           string              `xml:"policyID"`
		PolicyFriendlyName string              `xml:"policyFriendlyName"`
		NextUpdateHours    int                 `xml:"nextUpdateHours"`
		PoliciesNotChanged bool                `xml:"policiesNotChanged"`
		Policies           []CertificatePolicy `xml:"policies>policy"`
	} `xml:"response"`
	CAs  []CA  `xml:"cAs>cA"`
	OIDs []OID `xml:"oIDs>oID"`
}

func formatSOAPFault(f *soapFault) error {
	if f == nil {
		return nil
	}
	code := strings.TrimSpace(f.Code.Value)
	if sub := strings.TrimSpace(f.Code.Subcode.Value); sub != "" {
		code += "/" + sub
	}
	reason := strings.TrimSpace(strings.Join(f.Reason.Text, "; "))
	if code == "" && reason == "" {
		return errors.New("SOAP fault")
	}
	return fmt.Errorf("SOAP fault (%s): %s", code, reason)
}

func parseSOAPFault(raw []byte) error {
	var env soapResponseEnvelope
	if err := xml.Unmarshal(raw, &env); err != nil {
		return nil
	}
	return formatSOAPFault(env.Body.Fault)
}

// ParseGetPoliciesResponse parses a SOAP 1.2 MS-XCEP GetPoliciesResponse XML document.
func ParseGetPoliciesResponse(raw []byte) (*GetPoliciesResponse, error) {
	var env soapResponseEnvelope
	if err := xml.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("xcep: decode SOAP XML: %w", err)
	}
	if env.Body.Fault != nil {
		return nil, formatSOAPFault(env.Body.Fault)
	}
	if env.Body.GetPoliciesResponse == nil {
		return nil, errors.New("xcep: missing GetPoliciesResponse in SOAP body")
	}

	w := env.Body.GetPoliciesResponse
	return &GetPoliciesResponse{
		PolicyID:           w.Response.PolicyID,
		PolicyFriendlyName: w.Response.PolicyFriendlyName,
		NextUpdateHours:    w.Response.NextUpdateHours,
		PoliciesNotChanged: w.Response.PoliciesNotChanged,
		Policies:           w.Response.Policies,
		CAs:                w.CAs,
		OIDs:               w.OIDs,
	}, nil
}

func randomUUIDURN() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
