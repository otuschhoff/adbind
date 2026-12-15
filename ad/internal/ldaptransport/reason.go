package ldaptransport

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/ad/observe"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

// ObserveError annotates err with a redacted LDAP result code or transport
// failure category when err wraps an *ldap.Error.
func ObserveError(err error) error {
	if err == nil {
		return nil
	}
	var reasoned observe.Reasoner
	if errors.As(err, &reasoned) && reasoned.ObserveReason() != "" {
		return err
	}
	var ldapErr *ldapwire.Error
	if !errors.As(err, &ldapErr) {
		return err
	}
	if ldapErr.ResultCode == ldapwire.ErrorNetwork && ldapErr.Err != nil {
		if reason := observe.Reason(ldapErr.Err); reason != "" {
			return observe.WithReason(err, reason) //nolint:wrapcheck // Preserve the underlying LDAP error with a redacted observation reason.
		}
	}
	if reason := ResultCodeReason(ldapErr.ResultCode); reason != "" {
		return observe.WithReason(err, reason) //nolint:wrapcheck // Preserve the underlying LDAP error with a redacted observation reason.
	}
	return err
}

// ResultCodeReason returns a redacted, low-cardinality RFC 4511 result name
// for an LDAP result code.
func ResultCodeReason(code uint16) string {
	if reason := standardLDAPResultReason(code); reason != "" {
		return reason
	}
	if reason := clientLDAPResultReason(code); reason != "" {
		return reason
	}
	if code == ldapwire.LDAPResultSuccess {
		return ""
	}
	return fmt.Sprintf("ldap_result_%d", code)
}

//nolint:gochecknoglobals // Immutable RFC 4511 LDAP result-code lookup table.
var standardLDAPResultReasons = map[uint16]string{
	ldapwire.LDAPResultOperationsError:              "operationsError",
	ldapwire.LDAPResultProtocolError:                "protocolError",
	ldapwire.LDAPResultTimeLimitExceeded:            "timeLimitExceeded",
	ldapwire.LDAPResultSizeLimitExceeded:            "sizeLimitExceeded",
	ldapwire.LDAPResultAuthMethodNotSupported:       "authMethodNotSupported",
	ldapwire.LDAPResultStrongAuthRequired:           "strongerAuthRequired",
	ldapwire.LDAPResultReferral:                     "referral",
	ldapwire.LDAPResultAdminLimitExceeded:           "adminLimitExceeded",
	ldapwire.LDAPResultUnavailableCriticalExtension: "unavailableCriticalExtension",
	ldapwire.LDAPResultConfidentialityRequired:      "confidentialityRequired",
	ldapwire.LDAPResultSaslBindInProgress:           "saslBindInProgress",
	ldapwire.LDAPResultNoSuchAttribute:              "noSuchAttribute",
	ldapwire.LDAPResultUndefinedAttributeType:       "undefinedAttributeType",
	ldapwire.LDAPResultInappropriateMatching:        "inappropriateMatching",
	ldapwire.LDAPResultConstraintViolation:          "constraintViolation",
	ldapwire.LDAPResultAttributeOrValueExists:       "attributeOrValueExists",
	ldapwire.LDAPResultInvalidAttributeSyntax:       "invalidAttributeSyntax",
	ldapwire.LDAPResultNoSuchObject:                 "noSuchObject",
	ldapwire.LDAPResultInvalidDNSyntax:              "invalidDNSyntax",
	ldapwire.LDAPResultInappropriateAuthentication:  "inappropriateAuthentication",
	ldapwire.LDAPResultInvalidCredentials:           "invalidCredentials",
	ldapwire.LDAPResultInsufficientAccessRights:     "insufficientAccessRights",
	ldapwire.LDAPResultBusy:                         "busy",
	ldapwire.LDAPResultUnavailable:                  "unavailable",
	ldapwire.LDAPResultUnwillingToPerform:           "unwillingToPerform",
	ldapwire.LDAPResultLoopDetect:                   "loopDetect",
	ldapwire.LDAPResultNamingViolation:              "namingViolation",
	ldapwire.LDAPResultObjectClassViolation:         "objectClassViolation",
	ldapwire.LDAPResultNotAllowedOnNonLeaf:          "notAllowedOnNonLeaf",
	ldapwire.LDAPResultNotAllowedOnRDN:              "notAllowedOnRDN",
	ldapwire.LDAPResultEntryAlreadyExists:           "entryAlreadyExists",
	ldapwire.LDAPResultObjectClassModsProhibited:    "objectClassModsProhibited",
	ldapwire.LDAPResultAffectsMultipleDSAs:          "affectsMultipleDSAs",
	ldapwire.LDAPResultOther:                        "other",
}

func standardLDAPResultReason(code uint16) string {
	return standardLDAPResultReasons[code]
}

func clientLDAPResultReason(code uint16) string {
	switch code {
	case ldapwire.ErrorNetwork:
		return "ldap_network_error"
	case ldapwire.ErrorUnexpectedMessage:
		return "ldap_unexpected_message"
	case ldapwire.ErrorUnexpectedResponse:
		return "ldap_unexpected_response"
	case ldapwire.LDAPResultServerDown:
		return "serverDown"
	case ldapwire.LDAPResultTimeout:
		return "timeout"
	case ldapwire.LDAPResultConnectError:
		return "connectError"
	default:
		return ""
	}
}
