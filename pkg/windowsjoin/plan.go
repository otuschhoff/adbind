// Package windowsjoin provisions dedicated credentials, never Windows host credentials.
package windowsjoin

import (
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

// SchemaVersion identifies the on-disk and result schema emitted by this package.
const (
	SchemaVersion = 1

	planModeCreate = "create"
	planModeAdopt  = "adopt"
	planModeRotate = "rotate"
	planModeResume = "resume"

	maxDNSNameLen     = 253
	maxAuthorityLen   = 256
	maxPlanTimeout    = 5 * time.Minute
	sidFullPartCount  = 8
	sidPrefixParts    = 4
	maxSIDComponent   = 10
	maxCandidateBytes = 65536
	aes128Etype       = 17
	aes128KeyBytes    = 16
	aes256Etype       = 18
	aes256KeyBytes    = 32
)

var (
	accountName = regexp.MustCompile(`^[A-Z0-9_][A-Z0-9_-]{0,14}\$$`)
	dnsLabel    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	guidText    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	operationID = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Options defines explicit delegated-authority and account lifecycle inputs.
type Options struct {
	Domain, Account, OU, Server, Keytab, User, CAFile string
	OwnershipRecord, AccountGUID, AccountSID, Resume  string
	AdoptExisting, Rotate, AcknowledgeAccountChange   bool
	DryRun                                            bool
	Timeout                                           time.Duration
}

// Plan contains no credentials and does not imply verified AD permissions.
type Plan struct {
	SchemaVersion   int           `json:"schema_version"`
	Mode            string        `json:"mode"`
	Domain          string        `json:"domain"`
	Realm           string        `json:"realm"`
	Account         string        `json:"account,omitempty"`
	Principal       string        `json:"principal,omitempty"`
	OU              string        `json:"ou,omitempty"`
	BaseDN          string        `json:"base_dn"`
	Server          string        `json:"server"`
	Keytab          string        `json:"keytab,omitempty"`
	OwnershipRecord string        `json:"ownership_record"`
	Authority       string        `json:"authority"`
	Timeout         time.Duration `json:"timeout"`
	DryRun          bool          `json:"dry_run"`
	Permission      string        `json:"permission"`
	ReadOnlyAD      bool          `json:"read_only_ad_lookups"`
}

func dnsName(name string) bool {
	if len(name) > maxDNSNameLen || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func resolvePlanMode(o Options) (string, error) {
	mode := planModeCreate
	modes := 0
	if o.AdoptExisting {
		mode = planModeAdopt
		modes++
	}
	if o.Rotate {
		mode = planModeRotate
		modes++
	}
	if o.Resume != "" {
		mode = planModeResume
		modes++
	}
	if modes > 1 {
		return "", errors.New("adopt-existing, rotate and resume are mutually exclusive")
	}
	return mode, nil
}

func validResumeOptions(o Options) bool {
	return operationID.MatchString(o.Resume) && o.Account == "" && o.OU == "" && o.Keytab == "" &&
		o.AccountGUID == "" && o.AccountSID == "" && !o.AcknowledgeAccountChange && o.OwnershipRecord != ""
}

// BuildPlan is pure. The caller additionally validates paths and confirms the
// Windows host's remote SID/GUID before acquiring any mutation capability.
func BuildPlan(o Options, hostShort string) (Plan, error) {
	p := Plan{
		SchemaVersion: SchemaVersion, Mode: planModeCreate, Domain: strings.ToLower(o.Domain),
		Server: strings.ToLower(o.Server), Account: strings.ToUpper(o.Account), Keytab: o.Keytab,
		Authority: o.User, OwnershipRecord: o.OwnershipRecord, Timeout: o.Timeout, DryRun: o.DryRun, Permission: "unverified",
	}
	if !dnsName(p.Domain) || !dnsName(p.Server) || !strings.HasSuffix(p.Server, "."+p.Domain) {
		return Plan{}, errors.New("explicit AD DNS domain and an exact DC DNS name in that domain are required")
	}
	p.Realm = strings.ToUpper(p.Domain)
	p.BaseDN = "DC=" + strings.ReplaceAll(p.Domain, ".", ",DC=")
	if p.Timeout == 0 {
		p.Timeout = time.Minute
	}
	if p.Timeout < time.Second || p.Timeout > maxPlanTimeout {
		return Plan{}, errors.New("timeout must be between one second and five minutes")
	}
	if p.Authority == "" || len(p.Authority) > maxAuthorityLen || strings.ContainsAny(p.Authority, "\x00\r\n") {
		return Plan{}, errors.New("explicit delegated authority user is required; do not supply a password")
	}
	mode, err := resolvePlanMode(o)
	if err != nil {
		return Plan{}, err
	}
	p.Mode = mode
	if p.Mode == planModeResume {
		if !validResumeOptions(o) {
			return Plan{}, errors.New("resume requires an operation ID and ownership record, without new-operation options")
		}
		return p, nil
	}
	return buildAccountPlan(p, o, hostShort)
}

func buildAccountPlan(p Plan, o Options, hostShort string) (Plan, error) {
	hostBase, _, _ := strings.Cut(hostShort, ".")
	if !accountName.MatchString(p.Account) || hostShort == "" ||
		strings.EqualFold(strings.TrimSuffix(p.Account, "$"), hostBase) {
		return Plan{}, errors.New("an explicit separate computer-style account (at most 15 characters before $) is required")
	}
	ou, err := targetContainer(o.OU, p.BaseDN)
	if err != nil {
		return Plan{}, err
	}
	p.OU = ou.String()
	if o.Keytab == "" || o.OwnershipRecord == "" || strings.EqualFold(o.Keytab, o.OwnershipRecord) {
		return Plan{}, errors.New("distinct explicit keytab and ownership-record paths are required")
	}
	p.Principal = p.Account + "@" + p.Realm
	if p.Mode == planModeCreate && (o.AccountGUID != "" || o.AccountSID != "" || o.AcknowledgeAccountChange) {
		return Plan{}, errors.New("new-account creation does not accept existing-account identity/change options")
	}
	if p.Mode != planModeCreate && (!guidText.MatchString(o.AccountGUID) || !validSID(o.AccountSID) || !o.AcknowledgeAccountChange) {
		return Plan{}, errors.New("adoption/rotation requires exact account GUID, SID, durable ownership and acknowledgement")
	}
	return p, nil
}

func targetContainer(container, baseDN string) (*adldap.DN, error) {
	ou, err := adldap.ParseDN(container)
	base, baseErr := adldap.ParseDN(baseDN)
	if err != nil || baseErr != nil || ou.EqualFold(base) || !base.AncestorOf(ou) {
		return nil, errors.New("explicit target OU/container must be beneath the selected domain naming context")
	}
	ouRDNs, baseRDNs := ou.RDNs(), base.RDNs()
	for _, rdn := range ouRDNs[:len(ouRDNs)-len(baseRDNs)] {
		if len(rdn.Attributes) != 1 || (!strings.EqualFold(rdn.Attributes[0].Type, "OU") &&
			!strings.EqualFold(rdn.Attributes[0].Type, "CN")) {
			return nil, errors.New("target must use single-valued OU/CN container components")
		}
	}
	return ou, nil
}

func validSID(value string) bool {
	rest, ok := strings.CutPrefix(value, "S-1-5-21-")
	if !ok {
		return false
	}
	count := 0
	for part := range strings.SplitSeq(rest, "-") {
		count++
		if count > sidFullPartCount-sidPrefixParts || !validSIDComponent(part) {
			return false
		}
	}
	return count == sidFullPartCount-sidPrefixParts
}

func validSIDComponent(part string) bool {
	if part == "" || len(part) > maxSIDComponent || part[0] == '0' {
		return false
	}
	var n uint64
	for _, digit := range part {
		if digit < '0' || digit > '9' {
			return false
		}
		n = n*10 + uint64(digit-'0')
	}
	return n <= 0xffffffff
}

// Identity records the exact Active Directory object fields required for safe ownership checks.
type Identity struct {
	GUID    string `json:"guid"`
	SID     string `json:"sid"`
	DN      string `json:"dn"`
	Account string `json:"account"`
	USN     string `json:"usn"`
	KVNO    uint32 `json:"kvno"`
}

// Validate checks that the object belongs to the approved container and is not the host account.
func (i Identity) Validate(p Plan, host Identity) error {
	if !guidText.MatchString(i.GUID) || !validSID(i.SID) || !decimalVersion(i.USN) ||
		!strings.EqualFold(i.Account, p.Account) || i.GUID == host.GUID || i.SID == host.SID ||
		!guidText.MatchString(host.GUID) || !validSID(host.SID) {
		return errors.New("dedicated object identity is missing, inconsistent or belongs to the Windows host")
	}
	dn, err := adldap.ParseDN(i.DN)
	ou, ouErr := adldap.ParseDN(p.OU)
	if err != nil || ouErr != nil || !ou.AncestorOf(dn) || len(dn.RDNs()) != len(ou.RDNs())+1 {
		return errors.New("dedicated object is not directly in the approved container")
	}
	return nil
}

func decimalVersion(value string) bool {
	if len(value) == 0 || len(value) > 20 || value == "0" || value[0] == '0' {
		return false
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}
