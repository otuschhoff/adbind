package windowsjoin

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

// ErrConditionalCleanupUnavailable indicates that compensation cannot prove an atomic conditional delete.
var ErrConditionalCleanupUnavailable = errors.New("AD does not provide proven atomic identity/version conditional deletion; administrator cleanup required")

type ldapRemote struct {
	conn        *ldap.Conn
	raw         net.Conn
	hostShort   string
	hostDNS     string
	plan        Plan
	createdGUID string
}

func connectAuthority(ctx context.Context, p Plan, caFile, hostShort, hostDNS string, password []byte) (*ldapRemote, error) {
	trust, err := ldaptransport.NewTrust(ldaptransport.Policy{CAFile: caFile})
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
	return &ldapRemote{conn: conn, raw: raw, hostShort: hostShort, hostDNS: hostDNS, plan: p}, nil
}

func (r *ldapRemote) bounded(ctx context.Context, operation func() error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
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

var objectAttributes = []string{
	"objectClass", "objectGUID", "objectSid", "sAMAccountName", "userAccountControl",
	"uSNChanged", "msDS-KeyVersionNumber", "msDS-SupportedEncryptionTypes", "description",
}

func directorySearch(conn *ldap.Conn, base, filter string, scope int, attributes []string, optional bool) (*ldap.Entry, error) {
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
		if optional {
			return nil, nil
		}
		return nil, errors.New("required directory object not found")
	}
	entry := result.Entries[0]
	if entry == nil || len(entry.Attributes) > 16 || len(entry.DN) > 2048 {
		return nil, errors.New("directory proof exceeds its bounds")
	}
	seen := make(map[string]bool)
	for _, attribute := range entry.Attributes {
		if attribute == nil {
			return nil, errors.New("directory proof has a missing attribute")
		}
		maxValues, maxBytes := 16, 2048
		if strings.EqualFold(attribute.Name, "msDS-ReplAttributeMetaData") {
			maxValues, maxBytes = 128, 16384
		}
		if len(attribute.Name) > 128 || len(attribute.Values) > maxValues ||
			len(attribute.ByteValues) > maxValues || seen[strings.ToLower(attribute.Name)] {
			return nil, errors.New("directory proof has malformed/duplicate attributes")
		}
		seen[strings.ToLower(attribute.Name)] = true
		for _, value := range attribute.ByteValues {
			if len(value) > maxBytes {
				return nil, errors.New("directory proof attribute exceeds its bound")
			}
		}
	}
	return entry, nil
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
		[]string{"defaultNamingContext", "dnsHostName"}, false)
	if err != nil {
		return err
	}
	if root == nil {
		return errors.New("verified DC rootDSE is missing")
	}
	naming, err := oneValue(root, "defaultNamingContext")
	if err != nil {
		return err
	}
	actual, err := ldap.ParseDN(naming)
	expected, parseErr := ldap.ParseDN(p.BaseDN)
	dc, hostErr := oneValue(root, "dnsHostName")
	if err != nil || parseErr != nil || hostErr != nil || !actual.EqualFold(expected) ||
		!strings.EqualFold(dc, p.Server) || root.DN != "" {
		return errors.New("verified DC rootDSE does not confirm selected domain/DC")
	}
	return nil
}

func parseObject(entry *ldap.Entry, allowDisabled bool) (Identity, error) {
	var i Identity
	if entry == nil {
		return i, errors.New("computer object is missing")
	}
	guid := entry.GetEqualFoldRawAttributeValues("objectGUID")
	sid := entry.GetEqualFoldRawAttributeValues("objectSid")
	if len(guid) != 1 || len(guid[0]) != 16 || len(sid) != 1 || len(sid[0]) != 28 {
		return i, errors.New("computer GUID/SID proof is invalid")
	}
	bytes := append([]byte(nil), guid[0]...)
	if string(bytes) == string(make([]byte, 16)) {
		return i, errors.New("computer object has an empty GUID")
	}
	for _, pair := range [][2]int{{0, 3}, {1, 2}, {4, 5}, {6, 7}} {
		bytes[pair[0]], bytes[pair[1]] = bytes[pair[1]], bytes[pair[0]]
	}
	text := hex.EncodeToString(bytes)
	i.GUID = text[:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:]
	i.SID = ldapattr.ExtractSID(string(sid[0]))
	if !validSID(i.SID) {
		return Identity{}, errors.New("computer object has an invalid domain SID")
	}
	account, accountErr := oneValue(entry, "sAMAccountName")
	usn, usnErr := oneValue(entry, "uSNChanged")
	uac, uacErr := oneValue(entry, "userAccountControl")
	flags, flagErr := strconv.ParseUint(uac, 10, 32)
	computer := false
	for _, class := range entry.GetEqualFoldAttributeValues("objectClass") {
		computer = computer || strings.EqualFold(class, "computer")
	}
	if accountErr != nil || usnErr != nil || uacErr != nil || flagErr != nil ||
		!decimalVersion(usn) || !computer || flags&0x3000 != 0x1000 ||
		flags&0x200 != 0 || !allowDisabled && flags&2 != 0 {
		return Identity{}, errors.New("computer object class, enabled state or version is invalid")
	}
	i.DN, i.Account, i.USN = entry.DN, strings.ToUpper(account), usn
	versions := entry.GetEqualFoldAttributeValues("msDS-KeyVersionNumber")
	if len(versions) != 0 {
		if len(versions) != 1 {
			return Identity{}, errors.New("computer key version is ambiguous")
		}
		n, err := strconv.ParseUint(versions[0], 10, 32)
		if err != nil || n == 0 {
			return Identity{}, errors.New("computer key version is invalid")
		}
		i.KVNO = uint32(n)
	}
	return i, nil
}

func (r *ldapRemote) Preflight(ctx context.Context, p Plan) (Identity, *Identity, error) {
	var host Identity
	var existing *Identity
	err := r.bounded(ctx, func() error {
		if err := confirmRoot(r.conn, p); err != nil {
			return err
		}
		hostEntry, err := directorySearch(r.conn, p.BaseDN,
			"(&(objectClass=computer)(|(sAMAccountName="+ldap.EscapeFilter(r.hostShort+"$")+
				")(dNSHostName="+ldap.EscapeFilter(r.hostDNS)+")))", ldap.ScopeWholeSubtree, objectAttributes, false)
		if err != nil {
			return err
		}
		host, err = parseObject(hostEntry, false)
		if err != nil {
			return err
		}
		if !strings.EqualFold(host.Account, r.hostShort+"$") {
			return errors.New("renamed Windows host identity is ambiguous; no mutation permitted")
		}
		container, err := directorySearch(r.conn, p.OU, "(|(objectClass=container)(objectClass=organizationalUnit))",
			ldap.ScopeBaseObject, []string{"objectClass"}, false)
		if err != nil || container == nil {
			return errors.New("approved OU/container could not be confirmed")
		}
		object, err := directorySearch(r.conn, p.BaseDN, "(sAMAccountName="+ldap.EscapeFilter(p.Account)+")",
			ldap.ScopeWholeSubtree, objectAttributes, true)
		if err != nil || object == nil {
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
		request.Attribute("sAMAccountName", []string{p.Account})
		request.Attribute("userPrincipalName", []string{p.Principal})
		request.Attribute("userAccountControl", []string{"4098"})
		request.Attribute("msDS-SupportedEncryptionTypes", []string{"24"})
		request.Attribute("description", []string{"adbind-operation:" + id})
		if err := r.conn.Add(request); err != nil {
			return errors.New("single-attempt dedicated account creation failed or is ambiguous")
		}
		entry, err := directorySearch(r.conn, request.DN, "(objectClass=computer)", ldap.ScopeBaseObject, objectAttributes, false)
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
			ldap.ScopeBaseObject, objectAttributes, false)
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
			request.Replace("userAccountControl", []string{"4096"})
		}
		if err := r.conn.Modify(request); err != nil {
			return errors.New("single-attempt dedicated password write failed or is ambiguous")
		}
		entry, err := directorySearch(r.conn, "<GUID="+i.GUID+">", "(objectClass=computer)",
			ldap.ScopeBaseObject, objectAttributes, false)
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
	return krb5.DeriveProvisioningKeytab(ctx, p.Account, p.Realm, p.Server, i.KVNO, password)
}

func (r *ldapRemote) Validate(ctx context.Context, p Plan, i Identity, candidate []byte) (Identity, error) {
	var proven Identity
	err := krb5.ValidateProvisioningLDAP(ctx, p.Account, p.Realm, p.Server, candidate, func(conn *ldap.Conn) error {
		if err := confirmRoot(conn, p); err != nil {
			return err
		}
		entry, err := directorySearch(conn, "<GUID="+i.GUID+">", "(objectClass=computer)",
			ldap.ScopeBaseObject, append(append([]string(nil), objectAttributes...), "msDS-ReplAttributeMetaData"), false)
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
		return Identity{}, err
	}
	return proven, nil
}

func (*ldapRemote) CompareDelete(context.Context, Plan, Identity, string) error {
	return ErrConditionalCleanupUnavailable
}
