package ldapread

import (
	"errors"
	"fmt"
	"math"
	"slices"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

// SearchScope selects which entries relative to the base DN can match.
type SearchScope int

// LDAP search scopes.
const (
	ScopeBaseObject SearchScope = iota
	ScopeSingleLevel
	ScopeWholeSubtree
)

// DerefAliases specifies when the server may dereference LDAP aliases.
type DerefAliases int

// LDAP alias dereferencing policies.
const (
	NeverDerefAliases DerefAliases = iota
	DerefInSearching
	DerefFindingBaseObj
	DerefAlways
)

// SearchControl carries an LDAP request control. A nil Value omits the
// control value; a non-nil empty slice sends an empty octet string.
// Value contains the raw octets, not an outer LDAP OCTET STRING encoding.
type SearchControl struct {
	OID         string
	Criticality bool
	Value       []byte
}

// SearchRequest describes a search. The zero scope is base object, the zero
// alias policy never dereferences aliases, and zero limits omit the respective
// server-side limits. TimeLimit is in seconds; SDK read budgets still apply.
// Paging is managed by the client and must not be supplied as a control.
type SearchRequest struct {
	BaseDN       string
	Scope        SearchScope
	DerefAliases DerefAliases
	SizeLimit    int
	TimeLimit    int
	TypesOnly    bool
	Filter       string
	Attributes   []string
	Controls     []SearchControl
}

// WireSearchRequest copies caller-owned data before it can enter the search pipeline.
func WireSearchRequest(request SearchRequest) (*ldap.SearchRequest, error) {
	if request.Scope < ScopeBaseObject || request.Scope > ScopeWholeSubtree {
		return nil, errors.New("invalid ldap search scope")
	}
	if request.DerefAliases < NeverDerefAliases || request.DerefAliases > DerefAlways {
		return nil, errors.New("invalid ldap alias dereferencing policy")
	}
	if !validSearchLimit(request.SizeLimit) || !validSearchLimit(request.TimeLimit) {
		return nil, fmt.Errorf("ldap search limits must be between zero and %d", math.MaxInt32)
	}
	controls, err := wireSearchControls(request.Controls)
	if err != nil {
		return nil, err
	}
	return &ldap.SearchRequest{
		BaseDN: request.BaseDN, Scope: int(request.Scope), DerefAliases: int(request.DerefAliases),
		SizeLimit: request.SizeLimit, TimeLimit: request.TimeLimit, TypesOnly: request.TypesOnly,
		Filter: request.Filter, Attributes: slices.Clone(request.Attributes), Controls: controls,
	}, nil
}

func validSearchLimit(limit int) bool { return limit >= 0 && limit <= math.MaxInt32 }

func wireSearchControls(controls []SearchControl) ([]ldap.Control, error) {
	wire := make([]ldap.Control, len(controls))
	for i, control := range controls {
		switch control.OID {
		case "":
			return nil, errors.New("ldap search control oid is required")
		case ldap.ControlTypePaging:
			return nil, errors.New("caller paging controls conflict with managed paging policy")
		}
		// ControlString only omits a value when the string is empty. Preserve
		// that representation for valueless controls used by legacy policy.
		if control.Value != nil && len(control.Value) == 0 {
			wire[i] = emptySearchControl{oid: control.OID, critical: control.Criticality}
			continue
		}
		wire[i] = ldap.NewControlString(control.OID, control.Criticality, string(control.Value))
	}
	return wire, nil
}

type emptySearchControl struct {
	oid      string
	critical bool
}

func (control emptySearchControl) GetControlType() string { return control.oid }
func (control emptySearchControl) String() string         { return control.oid }
func (control emptySearchControl) Encode() *ber.Packet {
	packet := ldap.NewControlString(control.oid, control.critical, "").Encode()
	packet.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "control value"))
	return packet
}
