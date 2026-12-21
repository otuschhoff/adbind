package windowsjoin

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

const (
	remoteOperationTimeout = 10 * time.Second
	maxProofAttributes     = 16
	maxProofDNBytes        = 2048
	maxProofValues         = 16
	maxProofValueBytes     = 2048
	guidByteLen            = 16
	domainSIDByteLen       = 28
	uacAccountDisable      = 0x0002
	uacNormalAccount       = 0x0200
	uacWorkstationTrust    = 0x1000
	uacTrustMask           = 0x3000
)

// ErrConditionalCleanupUnavailable indicates that compensation cannot prove an atomic conditional delete.
var ErrConditionalCleanupUnavailable = errors.New("AD does not provide proven atomic identity/version conditional deletion; administrator cleanup required")

type ldapRemote struct {
	logger *logging.Logger

	conn        *ldap.Conn
	raw         net.Conn
	hostShort   string
	hostDNS     string
	createdGUID string
}

func (r *ldapRemote) bounded(ctx context.Context, operation func() error) error {
	if r == nil || ctx == nil {
		return errors.New("delegated LDAP operation requires context and connection")
	}
	ctx, cancel := context.WithTimeout(ctx, remoteOperationTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start delegated LDAP operation: %w", err)
	}
	stop := netutil.CloseOnCancel(ctx, r.raw)
	defer stop()
	err := operation()
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("finish delegated LDAP operation: %w", contextErr)
	}
	return err
}

func objectAttributes() []string {
	return []string{
		schema.AttrObjectClass, schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrSAMAccountName, schema.AttrUserAccountControl,
		"uSNChanged", "msDS-KeyVersionNumber", "msDS-SupportedEncryptionTypes", "description",
	}
}

var errDirectoryObjectNotFound = errors.New("required directory object not found")

func directorySearch(conn *ldap.Conn, base, filter string, scope int, attributes []string, _ bool) (*ldap.Entry, error) {
	var controls []ldap.Control
	if scope == ldap.ScopeWholeSubtree {
		controls = []ldap.Control{ldap.NewControlString("1.2.840.113556.1.4.1339", true, "")}
	}
	result, err := conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 2, 5, false,
		filter, attributes, controls))
	if err != nil || result == nil || len(result.Referrals) != 0 || len(result.Entries) > 1 {
		return nil, errors.New("directory proof must be local to the pinned DC and unambiguous")
	}
	if len(result.Entries) == 0 {
		return nil, errDirectoryObjectNotFound
	}
	entry := result.Entries[0]
	if err := validateProofEntry(entry); err != nil {
		return nil, err
	}
	return entry, nil
}

func validateProofEntry(entry *ldap.Entry) error {
	if entry == nil || len(entry.Attributes) > maxProofAttributes || len(entry.DN) > maxProofDNBytes {
		return errors.New("directory proof exceeds its bounds")
	}
	seen := make(map[string]bool, len(entry.Attributes))
	for _, attribute := range entry.Attributes {
		if attribute == nil {
			return errors.New("directory proof has a missing attribute")
		}
		maxValues, maxBytes := maxProofValues, maxProofValueBytes
		if strings.EqualFold(attribute.Name, "msDS-ReplAttributeMetaData") {
			maxValues, maxBytes = maxReplMetadataValues, maxReplMetadataValueBytes
		}
		lowerName := strings.ToLower(attribute.Name)
		if len(attribute.Name) > maxReplAttrNameLen || len(attribute.Values) > maxValues ||
			len(attribute.ByteValues) > maxValues || seen[lowerName] {
			return errors.New("directory proof has malformed/duplicate attributes")
		}
		seen[lowerName] = true
		for _, value := range attribute.ByteValues {
			if len(value) > maxBytes {
				return errors.New("directory proof attribute exceeds its bound")
			}
		}
	}
	return nil
}

func oneValue(entry *ldap.Entry, name string) (string, error) {
	values := entry.GetEqualFoldAttributeValues(name)
	if len(values) != 1 || values[0] == "" {
		return "", errors.New("directory identity requires exactly one attribute value")
	}
	return values[0], nil
}

func confirmRoot(conn *ldap.Conn, p Plan) error {
	root, err := directorySearch(conn, "", "(objectClass=*)", ldap.ScopeBaseObject,
		[]string{schema.RootDSEDefaultNamingContext, schema.RootDSEDNSHostName}, false)
	if err != nil {
		return err
	}
	if root == nil {
		return errors.New("verified DC rootDSE is missing")
	}
	projected := adldap.Entry{DN: root.DN, Attributes: make([]adldap.Attribute, 0, len(root.Attributes))}
	for _, attribute := range root.Attributes {
		if !strings.EqualFold(attribute.Name, schema.RootDSEDefaultNamingContext) &&
			!strings.EqualFold(attribute.Name, schema.RootDSEDNSHostName) {
			continue
		}
		values := make([][]byte, 0, len(attribute.ByteValues))
		if len(attribute.ByteValues) != 0 {
			values = append(values, attribute.ByteValues...)
		} else {
			for _, value := range attribute.Values {
				values = append(values, []byte(value))
			}
		}
		projected.Attributes = append(projected.Attributes, adldap.Attribute{Name: attribute.Name, Values: values})
	}
	metadata, err := directory.DecodeRootDSE(&projected)
	if err != nil {
		return errors.New("verified DC rootDSE does not confirm selected domain/DC")
	}
	actual, err := adldap.ParseDN(metadata.DefaultNamingContext)
	expected, parseErr := adldap.ParseDN(p.BaseDN)
	if err != nil || parseErr != nil || metadata.DNSHostName == "" || !actual.EqualFold(expected) ||
		!strings.EqualFold(metadata.DNSHostName, p.Server) || root.DN != "" {
		return errors.New("verified DC rootDSE does not confirm selected domain/DC")
	}
	return nil
}

func parseObjectGUIDAndSID(entry *ldap.Entry) (string, string, error) {
	guid := entry.GetEqualFoldRawAttributeValues(schema.AttrObjectGUID)
	sid := entry.GetEqualFoldRawAttributeValues(schema.AttrObjectSID)
	if len(guid) != 1 || len(guid[0]) != guidByteLen || len(sid) != 1 || len(sid[0]) != domainSIDByteLen {
		return "", "", errors.New("computer GUID/SID proof is invalid")
	}
	var zeroGUID [guidByteLen]byte
	if bytes.Equal(guid[0], zeroGUID[:]) {
		return "", "", errors.New("computer object has an empty GUID")
	}
	guidText := ldapattr.FormatGUID(guid[0])
	sidText := ldapattr.ExtractSID(string(sid[0]))
	if !validSID(sidText) {
		return "", "", errors.New("computer object has an invalid domain SID")
	}
	return guidText, sidText, nil
}

func isValidComputerUAC(flags uint64, allowDisabled bool) bool {
	return flags&uacTrustMask == uacWorkstationTrust && flags&uacNormalAccount == 0 && (allowDisabled || flags&uacAccountDisable == 0)
}

func parseObject(entry *ldap.Entry, allowDisabled bool) (Identity, error) {
	if entry == nil {
		return Identity{}, errors.New("computer object is missing")
	}
	guidText, sidText, err := parseObjectGUIDAndSID(entry)
	if err != nil {
		return Identity{}, err
	}
	account, accountErr := oneValue(entry, schema.AttrSAMAccountName)
	usn, usnErr := oneValue(entry, "uSNChanged")
	uac, uacErr := oneValue(entry, schema.AttrUserAccountControl)
	flags, flagErr := strconv.ParseUint(uac, 10, 32)
	computer := false
	for _, class := range entry.GetEqualFoldAttributeValues(schema.AttrObjectClass) {
		computer = computer || strings.EqualFold(class, "computer")
	}
	if accountErr != nil || usnErr != nil || uacErr != nil || flagErr != nil ||
		!decimalVersion(usn) || !computer || !isValidComputerUAC(flags, allowDisabled) {
		return Identity{}, errors.New("computer object class, enabled state or version is invalid")
	}
	kvno, err := parseObjectKeyVersion(entry.GetEqualFoldAttributeValues("msDS-KeyVersionNumber"))
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		GUID: guidText, SID: sidText, DN: entry.DN, Account: strings.ToUpper(account), USN: usn, KVNO: kvno,
	}, nil
}

func parseObjectKeyVersion(versions []string) (uint32, error) {
	switch len(versions) {
	case 0:
		return 0, nil
	case 1:
		n, err := strconv.ParseUint(versions[0], 10, 32)
		if err != nil || n == 0 {
			return 0, errors.New("computer key version is invalid")
		}
		return uint32(n), nil
	default:
		return 0, errors.New("computer key version is ambiguous")
	}
}

func (r *ldapRemote) preflightHost(p Plan) (Identity, error) {
	entry, err := directorySearch(r.conn, p.BaseDN,
		"(&(objectClass=computer)(|(sAMAccountName="+adldap.EscapeFilter(r.hostShort+"$")+
			")(dNSHostName="+adldap.EscapeFilter(r.hostDNS)+")))", ldap.ScopeWholeSubtree, objectAttributes(), false)
	if err != nil {
		return Identity{}, err
	}
	host, err := parseObject(entry, false)
	if err != nil {
		return host, err
	}
	if !strings.EqualFold(host.Account, r.hostShort+"$") {
		return host, errors.New("renamed Windows host identity is ambiguous; no mutation permitted")
	}
	return host, nil
}

func (r *ldapRemote) Preflight(ctx context.Context, p Plan) (Identity, *Identity, error) {
	var host Identity
	var existing *Identity
	err := r.bounded(ctx, func() error {
		if err := confirmRoot(r.conn, p); err != nil {
			return err
		}
		var err error
		host, err = r.preflightHost(p)
		if err != nil {
			return err
		}
		container, err := directorySearch(r.conn, p.OU, "(|(objectClass=container)(objectClass=organizationalUnit))",
			ldap.ScopeBaseObject, []string{schema.AttrObjectClass}, false)
		if err != nil || container == nil {
			return errors.New("approved OU/container could not be confirmed")
		}
		object, err := directorySearch(r.conn, p.BaseDN, "(sAMAccountName="+adldap.EscapeFilter(p.Account)+")",
			ldap.ScopeWholeSubtree, objectAttributes(), true)
		if errors.Is(err, errDirectoryObjectNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		identity, err := parseObject(object, false)
		if err != nil {
			return err
		}
		existing = &identity
		return nil
	})
	return host, existing, err
}

func (r *ldapRemote) Create(ctx context.Context, p Plan, id string) (Identity, error) {
	var i Identity
	err := r.bounded(ctx, func() error {
		request := ldap.NewAddRequest("CN="+ldap.EscapeDN(strings.TrimSuffix(p.Account, "$"))+","+p.OU, nil)
		request.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
		request.Attribute("cn", []string{strings.TrimSuffix(p.Account, "$")})
		request.Attribute(schema.AttrSAMAccountName, []string{p.Account})
		request.Attribute("userPrincipalName", []string{p.Principal})
		request.Attribute(schema.AttrUserAccountControl, []string{"4098"})
		request.Attribute("msDS-SupportedEncryptionTypes", []string{"24"})
		request.Attribute("description", []string{"adbind-operation:" + id})
		if err := r.conn.Add(request); err != nil {
			return errors.New("single-attempt dedicated account creation failed or is ambiguous")
		}
		entry, err := directorySearch(r.conn, request.DN, "(objectClass=computer)", ldap.ScopeBaseObject, objectAttributes(), false)
		if err != nil {
			return err
		}
		marker, err := oneValue(entry, "description")
		if err != nil || marker != "adbind-operation:"+id {
			return errors.New("new object ownership marker was not confirmed")
		}
		i, err = parseObject(entry, true)
		if err == nil {
			r.createdGUID = i.GUID
		}
		return err
	})
	return i, err
}

func (r *ldapRemote) ReadIdentity(ctx context.Context, p Plan, i Identity) (Identity, error) {
	var current Identity
	err := r.bounded(ctx, func() error {
		entry, err := directorySearch(r.conn, "<GUID="+i.GUID+">", "(objectClass=computer)",
			ldap.ScopeBaseObject, objectAttributes(), false)
		if err != nil {
			return err
		}
		current, err = parseObject(entry, p.Mode == "create" && r.createdGUID == i.GUID)
		return err
	})
	return current, err
}

func (r *ldapRemote) SetPassword(ctx context.Context, p Plan, i Identity, password []byte) (Identity, error) {
	current, readErr := r.ReadIdentity(ctx, p, i)
	if readErr != nil || !sameVersion(i, current) {
		return Identity{}, errors.New("dedicated account version changed before explicit password mutation")
	}
	var changed Identity
	err := r.bounded(ctx, func() error {
		encoded := make([]byte, 2*len(password)+4)
		binary.LittleEndian.PutUint16(encoded[:2], '"')
		for index, char := range password {
			binary.LittleEndian.PutUint16(encoded[2+2*index:], uint16(char))
		}
		binary.LittleEndian.PutUint16(encoded[len(encoded)-2:], '"')
		defer clear(encoded)
		request := ldap.NewModifyRequest("<GUID="+i.GUID+">", nil)
		request.Replace("unicodePwd", []string{string(encoded)})
		if p.Mode == "create" && r.createdGUID == i.GUID {
			request.Replace(schema.AttrUserAccountControl, []string{"4096"})
		}
		if err := r.conn.Modify(request); err != nil {
			return errors.New("single-attempt dedicated password write failed or is ambiguous")
		}
		entry, err := directorySearch(r.conn, "<GUID="+i.GUID+">", "(objectClass=computer)",
			ldap.ScopeBaseObject, objectAttributes(), false)
		if err != nil {
			return err
		}
		changed, err = parseObject(entry, false)
		if err == nil {
			r.createdGUID = ""
		}
		return err
	})
	return changed, err
}

func (r *ldapRemote) DeriveKeytab(ctx context.Context, p Plan, i Identity, password []byte) ([]byte, error) {
	data, err := krb5.DeriveProvisioningKeytab(ctx, r.logger, p.Account, p.Realm, p.Server, i.KVNO, password)
	if err != nil {
		return data, fmt.Errorf("derive provisioning keytab: %w", err)
	}
	return data, nil
}

func (r *ldapRemote) Validate(ctx context.Context, p Plan, i Identity, candidate []byte) (Identity, error) {
	var proven Identity
	err := krb5.ValidateProvisioningLDAP(ctx, r.logger, p.Account, p.Realm, p.Server, candidate, func(conn *ldap.Conn) error {
		if err := confirmRoot(conn, p); err != nil {
			return err
		}
		entry, err := directorySearch(conn, "<GUID="+i.GUID+">", "(objectClass=computer)",
			ldap.ScopeBaseObject, append(objectAttributes(), "msDS-ReplAttributeMetaData"), false)
		if err != nil {
			return err
		}
		actual, err := parseObject(entry, false)
		if err != nil || !sameObject(actual, i) || actual.KVNO != i.KVNO {
			return errors.New("protected machine LDAP did not confirm exact object authority/version")
		}
		if actual.USN != i.USN {
			if err := confirmAuthenticationAdvance(i.USN, actual.USN,
				entry.GetEqualFoldAttributeValues("msDS-ReplAttributeMetaData")); err != nil {
				return err
			}
		}
		proven = actual
		return nil
	})
	if err != nil {
		return Identity{}, fmt.Errorf("validate provisioning keytab over protected LDAP: %w", err)
	}
	return proven, nil
}

func (*ldapRemote) CompareDelete(context.Context, Plan, Identity, string) error {
	return ErrConditionalCleanupUnavailable
}
