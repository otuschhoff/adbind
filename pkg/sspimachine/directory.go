package sspimachine

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

const (
	sspiVerifyTimeout       = 5 * time.Second
	sspiSearchTimeLimitSec  = 2
	sspiGUIDBytes           = 16
	sspiDomainSIDBytes      = 28
	sspiMaxIdentityAttrs    = 16
	sspiMaxDNBytes          = 2048
	sspiMaxAttrLen          = 128
	sspiUACAccountDisable   = 0x0002
	sspiUACNormalAccount    = 0x0200
	sspiUACWorkstationTrust = 0x1000
	sspiUACServerTrust      = 0x2000
)

func verifyDirectory(ctx context.Context, conn *ldap.Conn, raw net.Conn, owner *Client) error {
	if ctx == nil || conn == nil || owner == nil {
		return errors.New("SSPI directory verification requires context, connection and client")
	}
	bounded, cancel := context.WithTimeout(ctx, sspiVerifyTimeout)
	defer cancel()
	stop := netutil.CloseOnCancel(bounded, raw)
	defer stop()
	root, err := searchDirectory(bounded, conn, owner.options.DC, ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, sspiSearchTimeLimitSec, false,
		"(objectClass=*)", []string{schema.RootDSEDefaultNamingContext, schema.RootDSEDNSHostName}, nil))
	if err != nil {
		return err
	}
	if root == nil {
		return &ldaptransport.ProtectionError{Host: owner.options.DC, Err: errors.New("SSPI directory verification returned no root DSE")}
	}
	base := domaininfo.DomainToBaseDN(owner.options.Domain)
	if confirmErr := confirmRootDSE(root, base, owner.options.DC); confirmErr != nil {
		return confirmErr
	}
	result, err := searchDirectory(bounded, conn, owner.options.DC, machineAccountSearch(base, owner.identity.Computer))
	if err != nil {
		return err
	}
	if err := owner.confirmDirectory(result); err != nil {
		return err
	}
	stop()
	if err := bounded.Err(); err != nil {
		return fmt.Errorf("finish verifying SSPI directory identity: %w", err)
	}
	return nil
}

func confirmRootDSE(root *ldap.Entry, base, dc string) error {
	expected, err := ldap.ParseDN(base)
	if err != nil {
		return fmt.Errorf("parse expected SSPI directory naming context: %w", err)
	}
	// A case-fold match against the validated ASCII pin cannot have more
	// runes than the pin. Bound the raw value before the SDK copies it.
	metadata, err := decodeRootDSEProof(root, utf8.UTFMax*len(dc))
	if err != nil {
		return &ldaptransport.ProtectionError{Host: dc, Err: fmt.Errorf("decode SSPI root DSE proof: %w", err)}
	}
	if !strings.EqualFold(metadata.DNSHostName, dc) {
		return &ldaptransport.ProtectionError{
			Host: dc, Err: errors.New("SSPI root DSE did not confirm the pinned DC and domain"),
		}
	}
	actual, err := ldap.ParseDN(metadata.DefaultNamingContext)
	if err != nil || !expected.EqualFold(actual) {
		return &ldaptransport.ProtectionError{
			Host: dc, Err: errors.New("SSPI directory naming context differs from machine authority"),
		}
	}
	return nil
}

// searchDirectory has already checked attribute bounds and block uniqueness.
func decodeRootDSEProof(root *ldap.Entry, maxHostBytes int) (directory.RootDSEMetadata, error) {
	const maxContextBytes = 2048
	const projectedAttributes = 2
	projected := adldap.Entry{DN: root.DN, Attributes: make([]adldap.Attribute, 0, projectedAttributes)}
	for _, attribute := range root.Attributes {
		// Pass only the exact attributes requested on this socket. Optioned
		// variants and unsolicited attributes were never part of SSPI proof.
		var limit int
		switch {
		case strings.EqualFold(attribute.Name, schema.RootDSEDefaultNamingContext):
			limit = maxContextBytes
		case strings.EqualFold(attribute.Name, schema.RootDSEDNSHostName):
			limit = maxHostBytes
		default:
			continue
		}
		values := attribute.ByteValues
		for _, value := range values {
			if len(value) > limit {
				return directory.RootDSEMetadata{}, errors.New("SSPI root DSE identity value exceeds its bound")
			}
		}
		projected.Attributes = append(projected.Attributes, adldap.Attribute{Name: attribute.Name, Values: values})
	}
	metadata, err := directory.DecodeRootDSE(&projected)
	if err != nil {
		return directory.RootDSEMetadata{}, fmt.Errorf("decode projected attributes: %w", err)
	}
	return metadata, nil
}

func searchDirectory(ctx context.Context, conn *ldap.Conn, dc string, request *ldap.SearchRequest) (*ldap.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start SSPI directory search: %w", err)
	}
	result, err := conn.Search(request)
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, fmt.Errorf("finish SSPI directory search: %w", contextErr)
	}
	if err != nil {
		return nil, fmt.Errorf("search SSPI directory: %w", err)
	}
	if result == nil {
		return nil, &ldaptransport.ProtectionError{Host: dc, Err: errors.New("SSPI directory verification requires exactly one local authoritative object")}
	}
	if len(result.Entries) != 1 || result.Entries[0] == nil || len(result.Referrals) != 0 {
		return nil, &ldaptransport.ProtectionError{Host: dc, Err: fmt.Errorf(
			"SSPI directory verification requires exactly one local authoritative object (base_scope=%t entries=%d referrals=%d)",
			request.Scope == ldap.ScopeBaseObject, len(result.Entries), len(result.Referrals))}
	}
	if err := validateIdentityAttributes(result.Entries[0]); err != nil {
		return nil, &ldaptransport.ProtectionError{Host: dc, Err: err}
	}
	return result.Entries[0], nil
}

func machineAccountSearch(base, computer string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, sspiSearchTimeLimitSec, false,
		"(&(objectClass=computer)(sAMAccountName="+ldap.EscapeFilter(computer+"$")+"))",
		[]string{"objectClass", schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrSAMAccountName, schema.AttrUserAccountControl},
		[]ldap.Control{ldap.NewControlString("1.2.840.113556.1.4.1339", true, "")})
}

func (c *Client) confirmDirectory(entry *ldap.Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func() error {
		return c.fail(&ldaptransport.ProtectionError{Host: c.options.DC, Err: errors.New("SSPI directory object does not confirm an enabled machine account")})
	}
	if c.state != negotiated || !time.Now().Before(c.expires) || entry == nil || len(entry.DN) > sspiMaxDNBytes {
		return fail()
	}
	if err := validateIdentityAttributes(entry); err != nil {
		return fail()
	}
	base, err := ldap.ParseDN(domaininfo.DomainToBaseDN(c.options.Domain))
	if err != nil {
		return fail()
	}
	dn, err := ldap.ParseDN(entry.DN)
	if err != nil || !base.AncestorOfFold(dn) {
		return fail()
	}
	sid, guid, ok := confirmedMachineIDs(entry, c.identity.Computer)
	if !ok {
		return fail()
	}
	if c.objectSID != "" && (c.objectSID != sid || c.objectGUID != guid) {
		return fail()
	}
	c.objectSID, c.objectGUID = sid, guid
	return nil
}

func confirmedMachineIDs(entry *ldap.Entry, computerName string) (string, string, bool) {
	accounts := entry.GetEqualFoldAttributeValues(schema.AttrSAMAccountName)
	uac := entry.GetEqualFoldAttributeValues(schema.AttrUserAccountControl)
	guids := entry.GetEqualFoldRawAttributeValues(schema.AttrObjectGUID)
	sids := entry.GetEqualFoldRawAttributeValues(schema.AttrObjectSID)
	var zeroGUID [sspiGUIDBytes]byte
	if len(accounts) != 1 || !strings.EqualFold(accounts[0], computerName+"$") || len(uac) != 1 || len(uac[0]) > 10 ||
		len(guids) != 1 || len(guids[0]) != sspiGUIDBytes || bytes.Equal(guids[0], zeroGUID[:]) || len(sids) != 1 || len(sids[0]) != sspiDomainSIDBytes {
		return "", "", false
	}
	flags, err := strconv.ParseUint(uac[0], 10, 32)
	trust := flags & (sspiUACWorkstationTrust | sspiUACServerTrust)
	if err != nil || flags&sspiUACAccountDisable != 0 || (trust != sspiUACWorkstationTrust && trust != sspiUACServerTrust) || flags&sspiUACNormalAccount != 0 {
		return "", "", false
	}
	computer := false
	for _, class := range entry.GetEqualFoldAttributeValues("objectClass") {
		computer = computer || strings.EqualFold(class, "computer")
	}
	sid := ldapattr.ExtractSID(string(sids[0]))
	if !computer || !strings.HasPrefix(sid, "S-1-5-21-") {
		return "", "", false
	}
	return sid, hex.EncodeToString(guids[0]), true
}

func validateIdentityAttributes(entry *ldap.Entry) error {
	if len(entry.Attributes) > sspiMaxIdentityAttrs {
		return errors.New("SSPI identity response exceeds its attribute bound")
	}
	seen := make(map[string]bool, len(entry.Attributes))
	for _, attribute := range entry.Attributes {
		if attribute == nil || len(attribute.Name) == 0 || len(attribute.Name) > sspiMaxAttrLen ||
			len(attribute.Values) > sspiMaxAttrLen || len(attribute.ByteValues) > sspiMaxAttrLen {
			return errors.New("SSPI identity attribute is malformed or exceeds its bound")
		}
		name := strings.ToLower(attribute.Name)
		if seen[name] {
			return errors.New("SSPI identity response has ambiguous duplicate attributes")
		}
		seen[name] = true
	}
	return nil
}
