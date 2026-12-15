package directory

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/adbind/ad/syntax"
	"github.com/otuschhoff/ldap/v3"
)

const (
	attrUPN                = "userPrincipalName"
	attrGivenName          = "givenName"
	attrSN                 = "sn"
	attrMail               = "mail"
	attrDepartment         = "department"
	attrTitle              = "title"
	attrDescription        = "description"
	attrManagedBy          = "managedBy"
	attrGroupType          = "groupType"
	attrLastLogonTimestamp = "lastLogonTimestamp"
	attrWhenCreated        = "whenCreated"
	attrWhenChanged        = "whenChanged"
	attrHomeDirectory      = "homeDirectory"
	attrUnixHomeDirectory  = "unixHomeDirectory"
	attrLoginShell         = "loginShell"
	attrGecos              = "gecos"
	attrSPN                = "servicePrincipalName"
	attrName               = "name"
	attrGPLink             = "gPLink"
	attrTargetAddress      = "targetAddress"
)

// UserDetails is a caller-owned typed projection of an Active Directory user
// object, including identity, account state, timestamps, and optional RFC 2307
// POSIX attributes.
type UserDetails struct {
	DN                  string
	GUID                secdesc.GUID
	SID                 secdesc.SID
	CN                  string
	SAMAccountName      string
	UserPrincipalName   string
	DisplayName         string
	GivenName           string
	SN                  string
	Mail                string
	Department          string
	Title               string
	UserAccountControl  uint32
	PrimaryGroupID      uint32
	AccountExpires      time.Time
	AccountExpiresNever bool
	PwdLastSet          time.Time
	PwdLastSetNever     bool
	LastLogonTimestamp  time.Time
	LockoutTime         time.Time
	WhenCreated         time.Time
	WhenChanged         time.Time
	UIDNumber           *uint32
	GIDNumber           *uint32
	HomeDirectory       string
	UnixHomeDirectory   string
	LoginShell          string
	Gecos               string
}

// Enabled reports whether ACCOUNTDISABLE is clear on u.UserAccountControl.
func (u UserDetails) Enabled() bool {
	return u.UserAccountControl&syntax.UACAccountDisable == 0
}

// Locked reports whether u has a nonzero lockoutTime or UACLockout flag set.
func (u UserDetails) Locked() bool {
	return !u.LockoutTime.IsZero() || u.UserAccountControl&syntax.UACLockout != 0
}

// DefaultUserAttributes returns the attribute list projected by [DecodeUserDetails].
func DefaultUserAttributes() []string {
	return []string{
		schema.AttrObjectGUID,
		schema.AttrObjectSID,
		schema.AttrCN,
		schema.AttrSAMAccountName,
		attrUPN,
		schema.AttrDisplayName,
		attrGivenName,
		attrSN,
		attrMail,
		attrDepartment,
		attrTitle,
		schema.AttrUserAccountControl,
		attrPrimaryGroupID,
		attrAccountExpires,
		attrPwdLastSet,
		attrLastLogonTimestamp,
		attrLockoutTime,
		attrWhenCreated,
		attrWhenChanged,
		schema.AttrUIDNumber,
		schema.AttrGIDNumber,
		attrHomeDirectory,
		attrUnixHomeDirectory,
		attrLoginShell,
		attrGecos,
	}
}

// DecodeUserDetails decodes a caller-owned [UserDetails] snapshot from entry.
func DecodeUserDetails(entry *adldap.Entry) (UserDetails, error) {
	if entry == nil {
		return UserDetails{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return UserDetails{}, fmt.Errorf("user dn: %w", err)
	}
	u := UserDetails{DN: entry.DN}
	if err := decodeOptionalGUIDAndSID(entry, &u.GUID, &u.SID); err != nil {
		return UserDetails{}, err
	}
	if err := decodeUserIdentityStrings(entry, &u); err != nil {
		return UserDetails{}, err
	}
	if err := decodeUserStateAndTimes(entry, &u); err != nil {
		return UserDetails{}, err
	}
	if err := decodeUserPOSIX(entry, &u); err != nil {
		return UserDetails{}, err
	}
	return u, nil
}

// ReadUserDetails looks up a unique user by sAMAccountName under baseDN and
// decodes [UserDetails].
func ReadUserDetails(ctx context.Context, searcher Searcher, baseDN, sam string) (UserDetails, error) {
	selector, err := UserBySAM(sam)
	if err != nil {
		return UserDetails{}, err
	}
	entry, err := FindUnique(ctx, searcher, baseDN, selector, DefaultUserAttributes())
	if err != nil {
		return UserDetails{}, err
	}
	return DecodeUserDetails(entry)
}

// GroupDetails is a caller-owned typed projection of an Active Directory group.
type GroupDetails struct {
	DN             string
	GUID           secdesc.GUID
	SID            secdesc.SID
	CN             string
	SAMAccountName string
	DisplayName    string
	Description    string
	Mail           string
	ManagedBy      string
	GroupType      uint32
	Scope          GroupScope
	Category       GroupCategory
	GIDNumber      *uint32
	WhenCreated    time.Time
	WhenChanged    time.Time
}

// DefaultGroupAttributes returns the attribute list projected by [DecodeGroupDetails].
func DefaultGroupAttributes() []string {
	return []string{
		schema.AttrObjectGUID,
		schema.AttrObjectSID,
		schema.AttrCN,
		schema.AttrSAMAccountName,
		schema.AttrDisplayName,
		attrDescription,
		attrMail,
		attrManagedBy,
		attrGroupType,
		schema.AttrGIDNumber,
		attrWhenCreated,
		attrWhenChanged,
	}
}

// DecodeGroupDetails decodes a caller-owned [GroupDetails] snapshot from entry.
func DecodeGroupDetails(entry *adldap.Entry) (GroupDetails, error) {
	if entry == nil {
		return GroupDetails{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return GroupDetails{}, fmt.Errorf("group dn: %w", err)
	}
	g := GroupDetails{DN: entry.DN}
	if err := decodeOptionalGUIDAndSID(entry, &g.GUID, &g.SID); err != nil {
		return GroupDetails{}, err
	}
	if err := decodeStringFields(entry, []stringFieldSpec{
		{schema.AttrCN, &g.CN},
		{schema.AttrSAMAccountName, &g.SAMAccountName},
		{schema.AttrDisplayName, &g.DisplayName},
		{attrDescription, &g.Description},
		{attrMail, &g.Mail},
		{attrManagedBy, &g.ManagedBy},
	}); err != nil {
		return GroupDetails{}, err
	}
	gt, err := optionalSignedUint32(entry, attrGroupType)
	if err != nil {
		return GroupDetails{}, err
	}
	g.GroupType = gt
	g.Scope = decodeGroupScope(gt)
	g.Category = decodeGroupCategory(gt)
	if g.GIDNumber, err = optionalUint32Ptr(entry, schema.AttrGIDNumber); err != nil {
		return GroupDetails{}, err
	}
	if g.WhenCreated, err = optionalGeneralizedTime(entry, attrWhenCreated); err != nil {
		return GroupDetails{}, err
	}
	if g.WhenChanged, err = optionalGeneralizedTime(entry, attrWhenChanged); err != nil {
		return GroupDetails{}, err
	}
	return g, nil
}

// ReadGroupDetails looks up a unique group by sAMAccountName under baseDN and
// decodes [GroupDetails].
func ReadGroupDetails(ctx context.Context, searcher Searcher, baseDN, sam string) (GroupDetails, error) {
	selector, err := GroupBySAM(sam)
	if err != nil {
		return GroupDetails{}, err
	}
	entry, err := FindUnique(ctx, searcher, baseDN, selector, DefaultGroupAttributes())
	if err != nil {
		return GroupDetails{}, err
	}
	return DecodeGroupDetails(entry)
}

// Computer is a caller-owned typed projection of an Active Directory computer object.
type Computer struct {
	DN                     string
	GUID                   secdesc.GUID
	SID                    secdesc.SID
	SAMAccountName         string
	DNSHostName            string
	OperatingSystem        string
	OperatingSystemVersion string
	ServicePrincipalNames  []string
	UserAccountControl     uint32
	ManagedBy              string
	LastLogonTimestamp     time.Time
}

// DefaultComputerAttributes returns the attribute list projected by [DecodeComputer].
func DefaultComputerAttributes() []string {
	return []string{
		schema.AttrObjectGUID,
		schema.AttrObjectSID,
		schema.AttrSAMAccountName,
		schema.AttrDNSHostName,
		attrOperatingSystem,
		attrOperatingSystemVersion,
		attrSPN,
		schema.AttrUserAccountControl,
		attrManagedBy,
		attrLastLogonTimestamp,
	}
}

// DecodeComputer decodes a caller-owned [Computer] snapshot from entry.
func DecodeComputer(entry *adldap.Entry) (Computer, error) {
	if entry == nil {
		return Computer{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return Computer{}, fmt.Errorf("computer dn: %w", err)
	}
	c := Computer{DN: entry.DN}
	if err := decodeOptionalGUIDAndSID(entry, &c.GUID, &c.SID); err != nil {
		return Computer{}, err
	}
	if err := decodeStringFields(entry, []stringFieldSpec{
		{schema.AttrSAMAccountName, &c.SAMAccountName},
		{schema.AttrDNSHostName, &c.DNSHostName},
		{attrOperatingSystem, &c.OperatingSystem},
		{attrOperatingSystemVersion, &c.OperatingSystemVersion},
		{attrManagedBy, &c.ManagedBy},
	}); err != nil {
		return Computer{}, err
	}
	spns, err := enrollmentStringList(entry, attrSPN)
	if err != nil {
		return Computer{}, fmt.Errorf("computer %s: %w", attrSPN, err)
	}
	c.ServicePrincipalNames = slices.Clone(spns)
	if c.UserAccountControl, err = optionalUint32(entry, schema.AttrUserAccountControl); err != nil {
		return Computer{}, err
	}
	if c.LastLogonTimestamp, _, err = optionalFileTime(entry, attrLastLogonTimestamp); err != nil {
		return Computer{}, err
	}
	return c, nil
}

// ReadComputer looks up a unique computer account by sAMAccountName under baseDN.
func ReadComputer(ctx context.Context, searcher Searcher, baseDN, sam string) (Computer, error) {
	selector, err := accountSelector(sam, "(&(objectClass=computer)")
	if err != nil {
		return Computer{}, err
	}
	entry, err := FindUnique(ctx, searcher, baseDN, selector, DefaultComputerAttributes())
	if err != nil {
		return Computer{}, err
	}
	return DecodeComputer(entry)
}

type stringFieldSpec struct {
	attr string
	dest *string
}

func decodeStringFields(entry *adldap.Entry, fields []stringFieldSpec) error {
	for _, f := range fields {
		v, err := enrollmentStringScalar(entry, f.attr, false, false)
		if err != nil {
			return fmt.Errorf("%s: %w", f.attr, err)
		}
		*f.dest = v
	}
	return nil
}

func decodeUserIdentityStrings(entry *adldap.Entry, u *UserDetails) error {
	return decodeStringFields(entry, []stringFieldSpec{
		{schema.AttrCN, &u.CN},
		{schema.AttrSAMAccountName, &u.SAMAccountName},
		{attrUPN, &u.UserPrincipalName},
		{schema.AttrDisplayName, &u.DisplayName},
		{attrGivenName, &u.GivenName},
		{attrSN, &u.SN},
		{attrMail, &u.Mail},
		{attrDepartment, &u.Department},
		{attrTitle, &u.Title},
	})
}

func decodeUserStateAndTimes(entry *adldap.Entry, u *UserDetails) error {
	var err error
	if u.UserAccountControl, err = optionalUint32(entry, schema.AttrUserAccountControl); err != nil {
		return err
	}
	if u.PrimaryGroupID, err = optionalUint32(entry, attrPrimaryGroupID); err != nil {
		return err
	}
	if u.AccountExpires, u.AccountExpiresNever, err = optionalFileTime(entry, attrAccountExpires); err != nil {
		return err
	}
	if u.PwdLastSet, u.PwdLastSetNever, err = optionalFileTime(entry, attrPwdLastSet); err != nil {
		return err
	}
	if u.LastLogonTimestamp, _, err = optionalFileTime(entry, attrLastLogonTimestamp); err != nil {
		return err
	}
	if u.LockoutTime, _, err = optionalFileTime(entry, attrLockoutTime); err != nil {
		return err
	}
	if u.WhenCreated, err = optionalGeneralizedTime(entry, attrWhenCreated); err != nil {
		return err
	}
	if u.WhenChanged, err = optionalGeneralizedTime(entry, attrWhenChanged); err != nil {
		return err
	}
	return nil
}

func decodeUserPOSIX(entry *adldap.Entry, u *UserDetails) error {
	var err error
	if u.UIDNumber, err = optionalUint32Ptr(entry, schema.AttrUIDNumber); err != nil {
		return err
	}
	if u.GIDNumber, err = optionalUint32Ptr(entry, schema.AttrGIDNumber); err != nil {
		return err
	}
	return decodeStringFields(entry, []stringFieldSpec{
		{attrHomeDirectory, &u.HomeDirectory},
		{attrUnixHomeDirectory, &u.UnixHomeDirectory},
		{attrLoginShell, &u.LoginShell},
		{attrGecos, &u.Gecos},
	})
}

func decodeOptionalGUIDAndSID(entry *adldap.Entry, guid *secdesc.GUID, sid *secdesc.SID) error {
	if err := decodeOptionalGUID(entry, guid); err != nil {
		return err
	}
	return decodeOptionalSIDAttr(entry, sid)
}

func decodeOptionalGUID(entry *adldap.Entry, guid *secdesc.GUID) error {
	if guid == nil {
		return nil
	}
	raw, err := enrollmentBinaryScalar(entry, schema.AttrObjectGUID)
	if err != nil {
		return fmt.Errorf("%s: %w", schema.AttrObjectGUID, err)
	}
	if len(raw) == 0 {
		return nil
	}
	decoded, err := syntax.DecodeGUID(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", schema.AttrObjectGUID, ErrMalformed)
	}
	*guid = decoded
	return nil
}

func decodeOptionalSIDAttr(entry *adldap.Entry, sid *secdesc.SID) error {
	if sid == nil {
		return nil
	}
	raw, err := enrollmentBinaryScalar(entry, schema.AttrObjectSID)
	if err != nil {
		return fmt.Errorf("%s: %w", schema.AttrObjectSID, err)
	}
	if len(raw) == 0 {
		return nil
	}
	decoded, consumed, err := secdesc.DecodeSID(raw)
	if err != nil || consumed != len(raw) {
		return fmt.Errorf("%s: %w", schema.AttrObjectSID, ErrMalformed)
	}
	*sid = decoded
	return nil
}

func optionalSignedUint32(entry *adldap.Entry, name string) (uint32, error) {
	raw, err := enrollmentStringScalar(entry, name, false, true)
	if err != nil || raw == "" {
		return 0, err
	}
	if v, uErr := strconv.ParseUint(raw, decimalBase, uint32BitSize); uErr == nil {
		return uint32(v), nil
	}
	if s, sErr := strconv.ParseInt(raw, decimalBase, uint32BitSize); sErr == nil {
		return uint32(s), nil //nolint:gosec // Active Directory encodes bit-31 groupType as signed 32-bit decimal.
	}
	return 0, fmt.Errorf("%s: %w", name, ErrMalformed)
}

func optionalUint32Ptr(entry *adldap.Entry, name string) (*uint32, error) {
	raw, err := enrollmentStringScalar(entry, name, false, true)
	if err != nil || raw == "" {
		return nil, err
	}
	v, parseErr := strconv.ParseUint(raw, decimalBase, uint32BitSize)
	if parseErr != nil {
		return nil, fmt.Errorf("%s: %w", name, ErrMalformed)
	}
	val := uint32(v)
	return &val, nil
}

func optionalFileTime(entry *adldap.Entry, name string) (time.Time, bool, error) {
	raw, err := enrollmentStringScalar(entry, name, false, true)
	if err != nil || raw == "" {
		return time.Time{}, false, err
	}
	t, never, parseErr := syntax.ParseFileTime(raw)
	if parseErr != nil {
		return time.Time{}, false, fmt.Errorf("%s: %w", name, ErrMalformed)
	}
	return t, never, nil
}

func optionalGeneralizedTime(entry *adldap.Entry, name string) (time.Time, error) {
	raw, err := enrollmentStringScalar(entry, name, false, true)
	if err != nil || raw == "" {
		return time.Time{}, err
	}
	t, parseErr := syntax.ParseGeneralizedTime(raw)
	if parseErr != nil {
		return time.Time{}, fmt.Errorf("%s: %w", name, ErrMalformed)
	}
	return t, nil
}

func decodeGroupScope(groupType uint32) GroupScope {
	switch {
	case groupType&syntax.GroupTypeAccountGlobal != 0:
		return GroupScopeGlobal
	case groupType&syntax.GroupTypeResourceLocal != 0:
		return GroupScopeDomainLocal
	case groupType&syntax.GroupTypeUniversal != 0:
		return GroupScopeUniversal
	default:
		return GroupScopeUnknown
	}
}

func decodeGroupCategory(groupType uint32) GroupCategory {
	if groupType&syntax.GroupTypeSecurityEnabled != 0 {
		return GroupCategorySecurity
	}
	return GroupCategoryDistribution
}

// searchSubtreeEntries is a shared bounded helper for List* projection readers.
func searchSubtreeEntries(
	ctx context.Context,
	searcher Searcher,
	baseDN string,
	scope int,
	filter string,
	attrs []string,
) ([]adldap.Entry, error) {
	if ctx == nil || searcher == nil {
		return nil, fmt.Errorf("directory list: %w: context and searcher required", ErrMalformed)
	}
	if err := validateDirectoryDN(baseDN); err != nil {
		return nil, fmt.Errorf("directory list base: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start directory list: %w", err)
	}
	req := ldap.NewSearchRequest(baseDN, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
	entries, err := searcher.Search(ctx, req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("finish directory list: %w", ctxErr)
		}
		if adldap.IsResultCode(err, adldap.ResultNoSuchObject) {
			return nil, nil
		}
		return nil, fmt.Errorf("search directory list: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish directory list: %w", ctxErr)
	}
	return entries, nil
}
