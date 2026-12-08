package ldaptransport

import (
	"errors"
	"fmt"

	ldapwire "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/observe"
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

func standardLDAPResultReason(code uint16) string {
	switch code {
	case ldapwire.LDAPResultOperationsError:
		return "operationsError"
	case ldapwire.LDAPResultProtocolError:
		return "protocolError"
	case ldapwire.LDAPResultTimeLimitExceeded:
		return "timeLimitExceeded"
	case ldapwire.LDAPResultSizeLimitExceeded:
		return "sizeLimitExceeded"
	case ldapwire.LDAPResultAuthMethodNotSupported:
		return "authMethodNotSupported"
	case ldapwire.LDAPResultStrongAuthRequired:
		return "strongerAuthRequired"
	case ldapwire.LDAPResultReferral:
		return "referral"
	case ldapwire.LDAPResultAdminLimitExceeded:
		return "adminLimitExceeded"
	case ldapwire.LDAPResultUnavailableCriticalExtension:
		return "unavailableCriticalExtension"
	case ldapwire.LDAPResultConfidentialityRequired:
		return "confidentialityRequired"
	case ldapwire.LDAPResultSaslBindInProgress:
		return "saslBindInProgress"
	case ldapwire.LDAPResultNoSuchAttribute:
		return "noSuchAttribute"
	case ldapwire.LDAPResultUndefinedAttributeType:
		return "undefinedAttributeType"
	case ldapwire.LDAPResultInappropriateMatching:
		return "inappropriateMatching"
	case ldapwire.LDAPResultConstraintViolation:
		return "constraintViolation"
	case ldapwire.LDAPResultAttributeOrValueExists:
		return "attributeOrValueExists"
	case ldapwire.LDAPResultInvalidAttributeSyntax:
		return "invalidAttributeSyntax"
	case ldapwire.LDAPResultNoSuchObject:
		return "noSuchObject"
	case ldapwire.LDAPResultInvalidDNSyntax:
		return "invalidDNSyntax"
	case ldapwire.LDAPResultInappropriateAuthentication:
		return "inappropriateAuthentication"
	case ldapwire.LDAPResultInvalidCredentials:
		return "invalidCredentials"
	case ldapwire.LDAPResultInsufficientAccessRights:
		return "insufficientAccessRights"
	case ldapwire.LDAPResultBusy:
		return "busy"
	case ldapwire.LDAPResultUnavailable:
		return "unavailable"
	case ldapwire.LDAPResultUnwillingToPerform:
		return "unwillingToPerform"
	case ldapwire.LDAPResultLoopDetect:
		return "loopDetect"
	case ldapwire.LDAPResultNamingViolation:
		return "namingViolation"
	case ldapwire.LDAPResultObjectClassViolation:
		return "objectClassViolation"
	case ldapwire.LDAPResultNotAllowedOnNonLeaf:
		return "notAllowedOnNonLeaf"
	case ldapwire.LDAPResultNotAllowedOnRDN:
		return "notAllowedOnRDN"
	case ldapwire.LDAPResultEntryAlreadyExists:
		return "entryAlreadyExists"
	case ldapwire.LDAPResultObjectClassModsProhibited:
		return "objectClassModsProhibited"
	case ldapwire.LDAPResultAffectsMultipleDSAs:
		return "affectsMultipleDSAs"
	case ldapwire.LDAPResultOther:
		return "other"
	default:
		return ""
	}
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
