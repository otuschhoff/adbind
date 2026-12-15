package directory

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	ber "github.com/go-asn1-ber/asn1-ber"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

const filterAllObjects = "(objectClass=*)"

type querierSearcher struct {
	querier Querier
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	k := rv.Kind()
	if k == reflect.Pointer || k == reflect.Interface || k == reflect.Slice ||
		k == reflect.Map || k == reflect.Func || k == reflect.Chan {
		return rv.IsNil()
	}
	return false
}

// SearcherFromQuerier adapts a go-ldap-free [Querier] (such as
// *adclient.Client, *adclient.SearchView, *adclient.RaceClient, *adldap.Client,
// or an offline mock) into a [Searcher] usable with every directory read helper
// (including ReadRangedValues, EffectiveGroupUsers, EffectiveUserGroups,
// ReadTokenGroups, ResolveSIDs, ReadSecurityDescriptor, ReadDomainMetadata,
// ListDomainControllers, ReadUserDetails, ReadGroupDetails, ReadComputer, and
// List* helpers).
//
// Controls (such as LDAP_SERVER_SD_FLAGS_OID), Scope, DerefAliases, SizeLimit,
// TimeLimit, TypesOnly, and any SearchOptions attached to a *adclient.SearchView
// (such as SingleNamingContext: true) are preserved across the conversion.
func SearcherFromQuerier(q Querier) Searcher { //nolint:ireturn // Explicit Searcher adapter for Querier callers.
	if isNilInterface(q) {
		return nil
	}
	return querierSearcher{querier: q}
}

func (adapter querierSearcher) Search(ctx context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
	if ctx == nil {
		return nil, fmt.Errorf("explicit context required: %w", ErrMalformed)
	}
	if req == nil {
		return nil, fmt.Errorf("explicit LDAP search request required: %w", ErrMalformed)
	}
	adReq, err := searchRequestFromWire(req)
	if err != nil {
		return nil, err
	}
	return adapter.querier.Query(ctx, adReq) //nolint:wrapcheck // Preserve the querier's exact error identity and result codes.
}

// ReadProfile forwards the underlying querier's ReadProfile when available so
// unique-read projection limits match the originating client.
func (adapter querierSearcher) ReadProfile() adldap.ReadProfile {
	if provider, ok := adapter.querier.(interface{ ReadProfile() adldap.ReadProfile }); ok {
		return provider.ReadProfile()
	}
	return adldap.DefaultReadProfile()
}

func searchRequestFromWire(req *ldap.SearchRequest) (adldap.SearchRequest, error) {
	scope, err := searchScopeFromWire(req.Scope)
	if err != nil {
		return adldap.SearchRequest{}, err
	}
	deref, err := derefAliasesFromWire(req.DerefAliases)
	if err != nil {
		return adldap.SearchRequest{}, err
	}
	controls, err := searchControlsFromWire(req.Controls)
	if err != nil {
		return adldap.SearchRequest{}, err
	}
	return adldap.SearchRequest{
		BaseDN:       req.BaseDN,
		Scope:        scope,
		DerefAliases: deref,
		SizeLimit:    req.SizeLimit,
		TimeLimit:    req.TimeLimit,
		TypesOnly:    req.TypesOnly,
		Filter:       req.Filter,
		Attributes:   slices.Clone(req.Attributes),
		Controls:     controls,
	}, nil
}

func searchScopeFromWire(scope int) (adldap.SearchScope, error) {
	switch scope {
	case ldap.ScopeBaseObject:
		return adldap.ScopeBaseObject, nil
	case ldap.ScopeSingleLevel:
		return adldap.ScopeSingleLevel, nil
	case ldap.ScopeWholeSubtree:
		return adldap.ScopeWholeSubtree, nil
	default:
		return 0, fmt.Errorf("invalid ldap search scope %d: %w", scope, ErrMalformed)
	}
}

func derefAliasesFromWire(deref int) (adldap.DerefAliases, error) {
	switch deref {
	case ldap.NeverDerefAliases:
		return adldap.NeverDerefAliases, nil
	case ldap.DerefInSearching:
		return adldap.DerefInSearching, nil
	case ldap.DerefFindingBaseObj:
		return adldap.DerefFindingBaseObj, nil
	case ldap.DerefAlways:
		return adldap.DerefAlways, nil
	default:
		return 0, fmt.Errorf("invalid ldap alias dereferencing policy %d: %w", deref, ErrMalformed)
	}
}

func searchControlsFromWire(wire []ldap.Control) ([]adldap.SearchControl, error) {
	if len(wire) == 0 {
		return nil, nil
	}
	out := make([]adldap.SearchControl, 0, len(wire))
	for _, ctrl := range wire {
		if isNilInterface(ctrl) {
			return nil, fmt.Errorf("nil ldap search control: %w", ErrMalformed)
		}
		sc, err := searchControlFromWire(ctrl)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, nil
}

func searchControlFromWire(ctrl ldap.Control) (adldap.SearchControl, error) {
	oid := ctrl.GetControlType()
	if oid == "" {
		return adldap.SearchControl{}, fmt.Errorf("ldap search control oid is required: %w", ErrMalformed)
	}
	if cs, ok := ctrl.(*ldap.ControlString); ok {
		var val []byte
		if cs.ControlValue != "" {
			val = []byte(cs.ControlValue)
		}
		return adldap.SearchControl{
			OID:         oid,
			Criticality: cs.Criticality,
			Value:       val,
		}, nil
	}
	return decodeControlBER(oid, ctrl.Encode())
}

func decodeControlBER(oid string, pkt *ber.Packet) (adldap.SearchControl, error) {
	if pkt == nil || len(pkt.Children) == 0 {
		return adldap.SearchControl{}, fmt.Errorf("malformed ldap control %q: %w", oid, ErrMalformed)
	}
	sc := adldap.SearchControl{OID: oid}
	idx := 1
	if idx < len(pkt.Children) && pkt.Children[idx].Tag == ber.TagBoolean {
		if b, ok := pkt.Children[idx].Value.(bool); ok {
			sc.Criticality = b
		}
		idx++
	}
	if idx < len(pkt.Children) {
		if pkt.Children[idx].Tag != ber.TagOctetString || idx+1 != len(pkt.Children) {
			return adldap.SearchControl{}, fmt.Errorf("malformed ldap control %q value: %w", oid, ErrMalformed)
		}
		val := pkt.Children[idx].ByteValue
		if val == nil {
			val = pkt.Children[idx].Data.Bytes()
		}
		if val == nil {
			val = []byte{}
		}
		sc.Value = slices.Clone(val)
	}
	return sc, nil
}
