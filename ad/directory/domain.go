package directory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/adbind/ad/syntax"
	"github.com/otuschhoff/ldap/v3"
)

const (
	primaryGroupIDWritableDC uint32 = 516
	primaryGroupIDRODC       uint32 = 521
	uint32BitSize                   = 32

	partitionsRDNPrefix = "CN=Partitions,"

	attrBehaviorVersion          = "msDS-Behavior-Version"
	attrMinPwdLength             = "minPwdLength"
	attrPwdHistoryLength         = "pwdHistoryLength"
	attrPwdProperties            = "pwdProperties"
	attrMaxPwdAge                = "maxPwdAge"
	attrMinPwdAge                = "minPwdAge"
	attrLockoutThreshold         = "lockoutThreshold"
	attrLockoutDuration          = "lockoutDuration"
	attrLockOutObservationWindow = "lockOutObservationWindow"
	attrNetBIOSName              = "nETBIOSName"
	attrOperatingSystem          = "operatingSystem"
	attrOperatingSystemVersion   = "operatingSystemVersion"
	attrPrimaryGroupID           = "primaryGroupID"
)

// DomainMetadata is a caller-owned snapshot of Active Directory domain-level
// identity and password/lockout policy attributes read from the domainDNS
// object and its crossRef entry in CN=Partitions.
type DomainMetadata struct {
	DN                            string
	NetBIOSName                   string
	DomainSID                     secdesc.SID
	DomainGUID                    secdesc.GUID
	FunctionalLevel               string
	FunctionalLevelName           string
	MinPwdLength                  int
	PwdHistoryLength              int
	PwdProperties                 uint32
	MaxPwdAge                     time.Duration
	MaxPwdAgeNever                bool
	MinPwdAge                     time.Duration
	MinPwdAgeNever                bool
	LockoutThreshold              int
	LockoutDuration               time.Duration
	LockoutDurationNever          bool
	LockoutObservationWindow      time.Duration
	LockoutObservationWindowNever bool
}

// DomainController is a caller-owned snapshot of a domain controller computer
// account in Active Directory, classifying writable DCs vs RODCs.
type DomainController struct {
	DN                     string
	Name                   string
	SAMAccountName         string
	DNSHostName            string
	Site                   string
	OperatingSystem        string
	OperatingSystemVersion string
	PrimaryGroupID         uint32
	UserAccountControl     uint32
	IsRODC                 bool
	IsWritable             bool
}

// FormatPasswordPolicy returns a concise operator-readable summary of the
// domain's password and account-lockout policy (e.g.
// "minLen=12, history=24, maxAge=90d, lockout=5/30m").
func (m DomainMetadata) FormatPasswordPolicy() string {
	var parts []string
	if m.MinPwdLength > 0 {
		parts = append(parts, "minLen="+strconv.Itoa(m.MinPwdLength))
	}
	if m.PwdHistoryLength > 0 {
		parts = append(parts, "history="+strconv.Itoa(m.PwdHistoryLength))
	}
	if v := formatPolicyDuration(m.MaxPwdAge, m.MaxPwdAgeNever); v != "" {
		parts = append(parts, "maxAge="+v)
	}
	lock := "lockout=" + strconv.Itoa(m.LockoutThreshold)
	if m.LockoutThreshold > 0 {
		if dur := formatPolicyDuration(m.LockoutDuration, m.LockoutDurationNever); dur != "" {
			lock += "/" + dur
		}
	}
	parts = append(parts, lock)
	return strings.Join(parts, ", ")
}

func formatPolicyDuration(dur time.Duration, never bool) string {
	const (
		secondsPerDay    = 86400
		secondsPerHour   = 3600
		secondsPerMinute = 60
	)
	if never {
		return "never"
	}
	if dur <= 0 {
		return ""
	}
	secs := int64(dur.Seconds())
	switch {
	case secs >= secondsPerDay && secs%secondsPerDay == 0:
		return fmt.Sprintf("%dd", secs/secondsPerDay)
	case secs >= secondsPerHour && secs%secondsPerHour == 0:
		return fmt.Sprintf("%dh", secs/secondsPerHour)
	case secs >= secondsPerMinute:
		return fmt.Sprintf("%dm", secs/secondsPerMinute)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}

// FunctionalLevelName maps an AD msDS-Behavior-Version string ("0".."10") to
// its Windows Server functional level label.
func FunctionalLevelName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	switch trimmed {
	case "":
		return ""
	case "0":
		return "Windows 2000"
	case "1":
		return "Windows Server 2003 Interim"
	case "2":
		return "Windows Server 2003"
	case "3":
		return "Windows Server 2008"
	case "4":
		return "Windows Server 2008 R2"
	case "5":
		return "Windows Server 2012"
	case "6":
		return "Windows Server 2012 R2"
	case "7":
		return "Windows Server 2016"
	case "10":
		return "Windows Server 2025"
	default:
		return "Unknown (" + trimmed + ")"
	}
}

// ReadDomainSID queries domainBase for the domainDNS object's binary objectSid
// and validates that it is a standard S-1-5-21-... domain SID.
func ReadDomainSID(ctx context.Context, q Querier, domainBase string) (secdesc.SID, error) {
	if ctx == nil || q == nil {
		return secdesc.SID{}, fmt.Errorf("read domain sid: %w: context and querier required", ErrMalformed)
	}
	if err := validateDirectoryDN(domainBase); err != nil {
		return secdesc.SID{}, fmt.Errorf("read domain sid base: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return secdesc.SID{}, fmt.Errorf("start read domain sid: %w", err)
	}
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       domainBase,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       "(objectClass=domainDNS)",
		Attributes:   []string{schema.AttrObjectSID},
	})
	if err != nil {
		return secdesc.SID{}, fmt.Errorf("query domain sid on %q: %w", domainBase, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return secdesc.SID{}, fmt.Errorf("finish domain sid query on %q: %w", domainBase, ctxErr)
	}
	if len(entries) == 0 {
		return secdesc.SID{}, ErrNotFound
	}
	if len(entries) != 1 {
		return secdesc.SID{}, fmt.Errorf("read domain sid on %q: %w: expected 1 entry, got %d", domainBase, ErrMalformed, len(entries))
	}
	sid, ok := entries[0].SID()
	if !ok {
		return secdesc.SID{}, fmt.Errorf("read domain sid on %q: %w", domainBase, ErrMissingAttribute)
	}
	const domainSIDSubAuthCount = 4
	const ntNonUniqueSubAuth = 21
	if sid.Revision != 1 || len(sid.SubAuthorities) != domainSIDSubAuthCount || sid.SubAuthorities[0] != ntNonUniqueSubAuth {
		return secdesc.SID{}, fmt.Errorf("read domain sid on %q: %w: unexpected SID %q", domainBase, ErrMalformed, sid.String())
	}
	return sid, nil
}

// ReadDomainMetadata reads domain-level identity (objectSid, objectGUID,
// msDS-Behavior-Version) and password/lockout policy attributes from
// rootDSE.DefaultNamingContext, plus the domain NetBIOS name from
// CN=Partitions,<rootDSE.ConfigurationNamingContext> when available.
func ReadDomainMetadata(ctx context.Context, searcher Searcher, rootDSE RootDSEMetadata) (DomainMetadata, error) {
	if ctx == nil || searcher == nil {
		return DomainMetadata{}, fmt.Errorf("domain metadata read: %w: context and searcher required", ErrMalformed)
	}
	if err := validateDirectoryDN(rootDSE.DefaultNamingContext); err != nil {
		return DomainMetadata{}, fmt.Errorf("domain metadata defaultNamingContext: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return DomainMetadata{}, fmt.Errorf("start domain metadata read: %w", err)
	}

	entries, err := searcher.Search(ctx, domainMetadataRequest(rootDSE.DefaultNamingContext))
	if err != nil {
		return DomainMetadata{}, fmt.Errorf("search domain metadata: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return DomainMetadata{}, fmt.Errorf("finish domain metadata search: %w", ctxErr)
	}
	if len(entries) != 1 {
		return DomainMetadata{}, fmt.Errorf("domain metadata expected 1 entry, got %d: %w", len(entries), ErrMalformed)
	}

	meta, err := decodeDomainMetadata(&entries[0])
	if err != nil {
		return DomainMetadata{}, err
	}
	if rootDSE.ConfigurationNamingContext != "" {
		netbios, nbErr := readDomainNetBIOSName(ctx, searcher, rootDSE.ConfigurationNamingContext, rootDSE.DefaultNamingContext)
		if nbErr != nil {
			return DomainMetadata{}, nbErr
		}
		meta.NetBIOSName = netbios
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return DomainMetadata{}, fmt.Errorf("finish domain metadata read: %w", ctxErr)
	}
	return meta, nil
}

// ListDomainControllers queries domainBase for writable and read-only domain
// controller computer accounts (primaryGroupID 516/521 or SERVER_TRUST_ACCOUNT
// / PARTIAL_SECRETS_ACCOUNT in userAccountControl) and returns them sorted
// deterministically by DNSHostName, Name, then DN.
func ListDomainControllers(ctx context.Context, searcher Searcher, domainBase string) ([]DomainController, error) {
	if ctx == nil || searcher == nil {
		return nil, fmt.Errorf("domain controller list: %w: context and searcher required", ErrMalformed)
	}
	if err := validateDirectoryDN(domainBase); err != nil {
		return nil, fmt.Errorf("domain controller base: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start domain controller list: %w", err)
	}

	entries, err := searcher.Search(ctx, domainControllersRequest(domainBase))
	if err != nil {
		return nil, fmt.Errorf("search domain controllers: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish domain controller search: %w", ctxErr)
	}

	dcs := make([]DomainController, 0, len(entries))
	for i := range entries {
		dc, decodeErr := decodeDomainController(&entries[i])
		if decodeErr != nil {
			return nil, fmt.Errorf("decode domain controller %q: %w", entries[i].DN, decodeErr)
		}
		dcs = append(dcs, dc)
	}
	slices.SortFunc(dcs, compareDomainControllers)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish domain controller list: %w", ctxErr)
	}
	return dcs, nil
}

// ListDomainControllersWithSites queries domainBase for domain controllers
// like [ListDomainControllers] and enriches each controller with its AD site
// name from CN=Sites,<configNamingContext> when configNamingContext is
// non-empty.
func ListDomainControllersWithSites(
	ctx context.Context,
	searcher Searcher,
	domainBase string,
	configNamingContext string,
) ([]DomainController, error) {
	dcs, err := ListDomainControllers(ctx, searcher, domainBase)
	if err != nil {
		return nil, err
	}
	if configNamingContext == "" || len(dcs) == 0 {
		return dcs, nil
	}
	siteMap, err := readServerSites(ctx, searcher, configNamingContext)
	if err != nil {
		return nil, err
	}
	for i := range dcs {
		hostKey := strings.ToLower(strings.TrimSuffix(dcs[i].DNSHostName, "."))
		if site, ok := siteMap[hostKey]; ok {
			dcs[i].Site = site
			continue
		}
		if site, ok := siteMap[strings.ToLower(dcs[i].Name)]; ok {
			dcs[i].Site = site
		}
	}
	return dcs, nil
}

func readServerSites(ctx context.Context, searcher Searcher, configNC string) (map[string]string, error) {
	if err := validateDirectoryDN(configNC); err != nil {
		return nil, fmt.Errorf("dc sites configurationNamingContext: %w", err)
	}
	req := ldap.NewSearchRequest(
		"CN=Sites,"+configNC,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=server)",
		[]string{schema.AttrCN, schema.AttrDNSHostName},
		nil,
	)
	entries, err := searcher.Search(ctx, req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("read server sites: %w", ctxErr)
		}
		if adldap.IsResultCode(err, adldap.ResultNoSuchObject) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("search server sites: %w", err)
	}
	const siteKeysPerServer = 2
	sites := make(map[string]string, len(entries)*siteKeysPerServer)
	for i := range entries {
		siteName := extractSiteFromServerDN(entries[i].DN)
		if siteName == "" {
			continue
		}
		if host, hErr := enrollmentStringScalar(&entries[i], schema.AttrDNSHostName, false, true); hErr == nil && host != "" {
			sites[strings.ToLower(strings.TrimSuffix(host, "."))] = siteName
		}
		if cn, cErr := enrollmentStringScalar(&entries[i], schema.AttrCN, false, false); cErr == nil && cn != "" {
			sites[strings.ToLower(cn)] = siteName
		}
	}
	return sites, nil
}

func extractSiteFromServerDN(dn string) string {
	parsed, err := adldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	// Server DN shape: CN=<Server>,CN=Servers,CN=<Site>,CN=Sites,<configNC>
	rdns := parsed.RDNs()
	for i := 0; i+2 < len(rdns); i++ {
		if len(rdns[i].Attributes) == 1 &&
			strings.EqualFold(rdns[i].Attributes[0].Type, "cn") &&
			strings.EqualFold(rdns[i].Attributes[0].Value, "Servers") &&
			len(rdns[i+1].Attributes) == 1 &&
			strings.EqualFold(rdns[i+1].Attributes[0].Type, "cn") {
			return rdns[i+1].Attributes[0].Value
		}
	}
	return ""
}

func domainMetadataRequest(defaultNC string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(
		defaultNC,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		uniqueSearchSizeLimit,
		0,
		false,
		"(objectClass=*)",
		[]string{
			schema.AttrObjectSID,
			schema.AttrObjectGUID,
			attrBehaviorVersion,
			attrMinPwdLength,
			attrPwdHistoryLength,
			attrPwdProperties,
			attrMaxPwdAge,
			attrMinPwdAge,
			attrLockoutThreshold,
			attrLockoutDuration,
			attrLockOutObservationWindow,
		},
		nil,
	)
}

func decodeDomainMetadata(entry *adldap.Entry) (DomainMetadata, error) {
	if entry == nil {
		return DomainMetadata{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return DomainMetadata{}, fmt.Errorf("domain metadata dn: %w", err)
	}
	meta := DomainMetadata{DN: entry.DN}

	if err := decodeDomainIDs(entry, &meta); err != nil {
		return DomainMetadata{}, err
	}
	level, err := enrollmentStringScalar(entry, attrBehaviorVersion, false, true)
	if err != nil {
		return DomainMetadata{}, fmt.Errorf("domain %s: %w", attrBehaviorVersion, err)
	}
	meta.FunctionalLevel = level
	meta.FunctionalLevelName = FunctionalLevelName(level)

	if err := decodeDomainPolicy(entry, &meta); err != nil {
		return DomainMetadata{}, err
	}
	return meta, nil
}

func decodeDomainIDs(entry *adldap.Entry, meta *DomainMetadata) error {
	sidBytes, err := enrollmentBinaryScalar(entry, schema.AttrObjectSID)
	if err != nil {
		return fmt.Errorf("domain %s: %w", schema.AttrObjectSID, err)
	}
	if len(sidBytes) == 0 {
		return fmt.Errorf("domain %s: %w", schema.AttrObjectSID, ErrMissingAttribute)
	}
	sid, consumed, err := secdesc.DecodeSID(sidBytes)
	if err != nil || consumed != len(sidBytes) {
		return fmt.Errorf("domain %s: %w", schema.AttrObjectSID, ErrMalformed)
	}
	meta.DomainSID = sid

	guidBytes, err := enrollmentBinaryScalar(entry, schema.AttrObjectGUID)
	if err != nil {
		return fmt.Errorf("domain %s: %w", schema.AttrObjectGUID, err)
	}
	if len(guidBytes) == 0 {
		return fmt.Errorf("domain %s: %w", schema.AttrObjectGUID, ErrMissingAttribute)
	}
	guid, err := syntax.DecodeGUID(guidBytes)
	if err != nil {
		return fmt.Errorf("domain %s: %w", schema.AttrObjectGUID, ErrMalformed)
	}
	meta.DomainGUID = guid
	return nil
}

func decodeDomainPolicy(entry *adldap.Entry, meta *DomainMetadata) error {
	var err error
	if meta.MinPwdLength, err = optionalNonNegInt(entry, attrMinPwdLength); err != nil {
		return err
	}
	if meta.PwdHistoryLength, err = optionalNonNegInt(entry, attrPwdHistoryLength); err != nil {
		return err
	}
	if meta.PwdProperties, err = optionalUint32(entry, attrPwdProperties); err != nil {
		return err
	}
	if meta.LockoutThreshold, err = optionalNonNegInt(entry, attrLockoutThreshold); err != nil {
		return err
	}
	if meta.MaxPwdAge, meta.MaxPwdAgeNever, err = optionalADDuration(entry, attrMaxPwdAge); err != nil {
		return err
	}
	if meta.MinPwdAge, meta.MinPwdAgeNever, err = optionalADDuration(entry, attrMinPwdAge); err != nil {
		return err
	}
	if meta.LockoutDuration, meta.LockoutDurationNever, err = optionalADDuration(entry, attrLockoutDuration); err != nil {
		return err
	}
	if meta.LockoutObservationWindow, meta.LockoutObservationWindowNever, err = optionalADDuration(entry, attrLockOutObservationWindow); err != nil {
		return err
	}
	return nil
}

func readDomainNetBIOSName(ctx context.Context, searcher Searcher, configNC, defaultNC string) (string, error) {
	if err := validateDirectoryDN(configNC); err != nil {
		return "", fmt.Errorf("domain partitions configurationNamingContext: %w", err)
	}
	req := ldap.NewSearchRequest(
		partitionsRDNPrefix+configNC,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		uniqueSearchSizeLimit,
		0,
		false,
		"(&(objectClass=crossRef)(nCName="+ldap.EscapeFilter(defaultNC)+"))",
		[]string{attrNetBIOSName},
		nil,
	)
	entries, err := searcher.Search(ctx, req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("read domain crossRef: %w", ctxErr)
		}
		if adldap.IsResultCode(err, adldap.ResultNoSuchObject) {
			return "", nil
		}
		return "", fmt.Errorf("search domain crossRef: %w", err)
	}
	if len(entries) == 0 {
		return "", nil
	}
	if len(entries) > 1 {
		return "", fmt.Errorf("domain crossRef: %w", ErrAmbiguous)
	}
	name, err := enrollmentStringScalar(&entries[0], attrNetBIOSName, false, true)
	if err != nil {
		return "", fmt.Errorf("domain crossRef %s: %w", attrNetBIOSName, err)
	}
	return name, nil
}

func domainControllersRequest(domainBase string) *ldap.SearchRequest {
	filter := fmt.Sprintf(
		"(&(objectClass=computer)(|(%s=%d)(%s=%d)(%s:%s:=%d)(%s:%s:=%d)))",
		attrPrimaryGroupID, primaryGroupIDWritableDC,
		attrPrimaryGroupID, primaryGroupIDRODC,
		schema.AttrUserAccountControl, schema.MatchingRuleBitAnd, syntax.UACServerTrustAccount,
		schema.AttrUserAccountControl, schema.MatchingRuleBitAnd, syntax.UACPartialSecretsAccount,
	)
	return ldap.NewSearchRequest(
		domainBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{
			schema.AttrCN,
			schema.AttrSAMAccountName,
			schema.AttrDNSHostName,
			attrOperatingSystem,
			attrOperatingSystemVersion,
			attrPrimaryGroupID,
			schema.AttrUserAccountControl,
		},
		nil,
	)
}

func decodeDomainController(entry *adldap.Entry) (DomainController, error) {
	if entry == nil {
		return DomainController{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return DomainController{}, fmt.Errorf("dc dn: %w", err)
	}
	name, err := enrollmentStringScalar(entry, schema.AttrCN, true, false)
	if err != nil {
		return DomainController{}, fmt.Errorf("dc %s: %w", schema.AttrCN, err)
	}
	sam, err := enrollmentStringScalar(entry, schema.AttrSAMAccountName, false, false)
	if err != nil {
		return DomainController{}, fmt.Errorf("dc %s: %w", schema.AttrSAMAccountName, err)
	}
	host, err := enrollmentStringScalar(entry, schema.AttrDNSHostName, false, true)
	if err != nil {
		return DomainController{}, fmt.Errorf("dc %s: %w", schema.AttrDNSHostName, err)
	}
	osName, err := enrollmentStringScalar(entry, attrOperatingSystem, false, false)
	if err != nil {
		return DomainController{}, fmt.Errorf("dc %s: %w", attrOperatingSystem, err)
	}
	osVer, err := enrollmentStringScalar(entry, attrOperatingSystemVersion, false, false)
	if err != nil {
		return DomainController{}, fmt.Errorf("dc %s: %w", attrOperatingSystemVersion, err)
	}
	pgid, err := optionalUint32(entry, attrPrimaryGroupID)
	if err != nil {
		return DomainController{}, err
	}
	uac, err := optionalUint32(entry, schema.AttrUserAccountControl)
	if err != nil {
		return DomainController{}, err
	}

	isRODC := pgid == primaryGroupIDRODC || uac&syntax.UACPartialSecretsAccount != 0
	isWritable := !isRODC && (pgid == primaryGroupIDWritableDC || uac&syntax.UACServerTrustAccount != 0)
	return DomainController{
		DN:                     entry.DN,
		Name:                   name,
		SAMAccountName:         sam,
		DNSHostName:            host,
		OperatingSystem:        osName,
		OperatingSystemVersion: osVer,
		PrimaryGroupID:         pgid,
		UserAccountControl:     uac,
		IsRODC:                 isRODC,
		IsWritable:             isWritable,
	}, nil
}

func optionalNonNegInt(entry *adldap.Entry, name string) (int, error) {
	raw, err := enrollmentStringScalar(entry, name, false, true)
	if err != nil || raw == "" {
		return 0, err
	}
	v, parseErr := strconv.Atoi(raw)
	if parseErr != nil || v < 0 {
		return 0, fmt.Errorf("domain %s: %w", name, ErrMalformed)
	}
	return v, nil
}

func optionalUint32(entry *adldap.Entry, name string) (uint32, error) {
	raw, err := enrollmentStringScalar(entry, name, false, true)
	if err != nil || raw == "" {
		return 0, err
	}
	v, parseErr := strconv.ParseUint(raw, decimalBase, uint32BitSize)
	if parseErr != nil {
		return 0, fmt.Errorf("domain %s: %w", name, ErrMalformed)
	}
	return uint32(v), nil
}

func optionalADDuration(entry *adldap.Entry, name string) (time.Duration, bool, error) {
	raw, err := enrollmentStringScalar(entry, name, false, true)
	if err != nil || raw == "" {
		return 0, false, err
	}
	d, never, parseErr := syntax.ParseADDuration(raw)
	if parseErr != nil {
		return 0, false, fmt.Errorf("domain %s: %w", name, ErrMalformed)
	}
	return d, never, nil
}

func compareDomainControllers(a, b DomainController) int {
	if diff := cmp.Compare(strings.ToLower(a.DNSHostName), strings.ToLower(b.DNSHostName)); diff != 0 {
		return diff
	}
	if diff := cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); diff != 0 {
		return diff
	}
	return cmp.Compare(a.DN, b.DN)
}
