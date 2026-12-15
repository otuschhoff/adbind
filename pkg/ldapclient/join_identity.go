package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/ldap/v3"
)

func verifyJoinedIdentity(ctx context.Context, conn *ldap.Conn, identity keytabutil.JoinIdentity) error {
	result, err := ldaputil.SearchBounded(ctx, conn, ldap.NewSearchRequest(
		"<GUID="+identity.ObjectGUID+">", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		2, 5, false, "(objectClass=computer)",
		[]string{schema.AttrObjectSID, schema.AttrObjectGUID, schema.AttrSAMAccountName, "dNSHostName", "msDS-KeyVersionNumber"}, nil), ldaptransport.ProxyFrameLimit)
	if err != nil {
		return fmt.Errorf("verify root-controlled joined identity over protected LDAP: %w", err)
	}
	if len(result.Entries) != 1 || len(result.Referrals) != 0 {
		return errors.New("joined machine identity is missing, ambiguous or referred")
	}
	entry := result.Entries[0]
	if entry == nil {
		return errors.New("joined machine identity is missing")
	}
	for _, attribute := range []string{schema.AttrObjectSID, schema.AttrObjectGUID, schema.AttrSAMAccountName, "dNSHostName", "msDS-KeyVersionNumber"} {
		if len(entry.GetAttributeValues(attribute)) != 1 {
			return errors.New("joined machine identity lacks unique authoritative attributes")
		}
	}
	account, _, _ := strings.Cut(identity.Principal, "@")
	kvno, kvnoErr := strconv.ParseUint(entry.GetAttributeValue("msDS-KeyVersionNumber"), 10, 32)
	dn, dnErr := ldap.ParseDN(entry.DN)
	expectedDN, expectedErr := ldap.ParseDN(identity.ObjectDN)
	if dnErr != nil || expectedErr != nil || !dn.EqualFold(expectedDN) || kvnoErr != nil || uint32(kvno) != identity.KVNO ||
		ldapattr.ExtractSID(entry.GetAttributeValue(schema.AttrObjectSID)) != identity.ObjectSID ||
		!strings.EqualFold(ldapattr.FormatGUID(entry.GetRawAttributeValue(schema.AttrObjectGUID)), identity.ObjectGUID) ||
		!strings.EqualFold(entry.GetAttributeValue(schema.AttrSAMAccountName), account) ||
		!strings.EqualFold(entry.GetAttributeValue("dNSHostName"), identity.FQDN) {
		return errors.New("protected machine SID/GUID/account/DNS identity differs from join ownership metadata")
	}
	return nil
}
