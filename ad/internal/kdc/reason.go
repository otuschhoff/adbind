package kdc

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

// ErrorReason returns the redacted RFC 4120 symbolic name for a KRB5 error code.
func ErrorReason(code int32) string {
	if reason := kdcErrorReason(code); reason != "" {
		return reason
	}
	if reason := apErrorReason(code); reason != "" {
		return reason
	}
	if code > 0 {
		return fmt.Sprintf("KRB_ERR_%d", code)
	}
	return ""
}

func kdcErrorReason(code int32) string {
	switch code {
	case errorcode.KDC_ERR_NONE:
		return ""
	case errorcode.KDC_ERR_NAME_EXP:
		return "KDC_ERR_NAME_EXP"
	case errorcode.KDC_ERR_SERVICE_EXP:
		return "KDC_ERR_SERVICE_EXP"
	case errorcode.KDC_ERR_BAD_PVNO:
		return "KDC_ERR_BAD_PVNO"
	case errorcode.KDC_ERR_C_OLD_MAST_KVNO:
		return "KDC_ERR_C_OLD_MAST_KVNO"
	case errorcode.KDC_ERR_S_OLD_MAST_KVNO:
		return "KDC_ERR_S_OLD_MAST_KVNO"
	case errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN:
		return "KDC_ERR_C_PRINCIPAL_UNKNOWN"
	case errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN:
		return "KDC_ERR_S_PRINCIPAL_UNKNOWN"
	case errorcode.KDC_ERR_PRINCIPAL_NOT_UNIQUE:
		return "KDC_ERR_PRINCIPAL_NOT_UNIQUE"
	case errorcode.KDC_ERR_NULL_KEY:
		return "KDC_ERR_NULL_KEY"
	case errorcode.KDC_ERR_CANNOT_POSTDATE:
		return "KDC_ERR_CANNOT_POSTDATE"
	case errorcode.KDC_ERR_NEVER_VALID:
		return "KDC_ERR_NEVER_VALID"
	case errorcode.KDC_ERR_POLICY:
		return "KDC_ERR_POLICY"
	case errorcode.KDC_ERR_BADOPTION:
		return "KDC_ERR_BADOPTION"
	case errorcode.KDC_ERR_ETYPE_NOSUPP:
		return "KDC_ERR_ETYPE_NOSUPP"
	case errorcode.KDC_ERR_SUMTYPE_NOSUPP:
		return "KDC_ERR_SUMTYPE_NOSUPP"
	case errorcode.KDC_ERR_PADATA_TYPE_NOSUPP:
		return "KDC_ERR_PADATA_TYPE_NOSUPP"
	case errorcode.KDC_ERR_TRTYPE_NOSUPP:
		return "KDC_ERR_TRTYPE_NOSUPP"
	case errorcode.KDC_ERR_CLIENT_REVOKED:
		return "KDC_ERR_CLIENT_REVOKED"
	case errorcode.KDC_ERR_SERVICE_REVOKED:
		return "KDC_ERR_SERVICE_REVOKED"
	case errorcode.KDC_ERR_TGT_REVOKED:
		return "KDC_ERR_TGT_REVOKED"
	case errorcode.KDC_ERR_CLIENT_NOTYET:
		return "KDC_ERR_CLIENT_NOTYET"
	case errorcode.KDC_ERR_SERVICE_NOTYET:
		return "KDC_ERR_SERVICE_NOTYET"
	case errorcode.KDC_ERR_KEY_EXPIRED:
		return "KDC_ERR_KEY_EXPIRED"
	case errorcode.KDC_ERR_PREAUTH_FAILED:
		return "KDC_ERR_PREAUTH_FAILED"
	case errorcode.KDC_ERR_PREAUTH_REQUIRED:
		return "KDC_ERR_PREAUTH_REQUIRED"
	case errorcode.KDC_ERR_SERVER_NOMATCH:
		return "KDC_ERR_SERVER_NOMATCH"
	case errorcode.KDC_ERR_MUST_USE_USER2USER:
		return "KDC_ERR_MUST_USE_USER2USER"
	case errorcode.KDC_ERR_PATH_NOT_ACCEPTED:
		return "KDC_ERR_PATH_NOT_ACCEPTED"
	case errorcode.KDC_ERR_SVC_UNAVAILABLE:
		return "KDC_ERR_SVC_UNAVAILABLE"
	case errorcode.KDC_ERR_WRONG_REALM:
		return "KDC_ERR_WRONG_REALM"
	default:
		return ""
	}
}

func apErrorReason(code int32) string {
	switch code {
	case errorcode.KRB_AP_ERR_BAD_INTEGRITY:
		return "KRB_AP_ERR_BAD_INTEGRITY"
	case errorcode.KRB_AP_ERR_TKT_EXPIRED:
		return "KRB_AP_ERR_TKT_EXPIRED"
	case errorcode.KRB_AP_ERR_TKT_NYV:
		return "KRB_AP_ERR_TKT_NYV"
	case errorcode.KRB_AP_ERR_REPEAT:
		return "KRB_AP_ERR_REPEAT"
	case errorcode.KRB_AP_ERR_NOT_US:
		return "KRB_AP_ERR_NOT_US"
	case errorcode.KRB_AP_ERR_BADMATCH:
		return "KRB_AP_ERR_BADMATCH"
	case errorcode.KRB_AP_ERR_SKEW:
		return "KRB_AP_ERR_SKEW"
	case errorcode.KRB_AP_ERR_BADADDR:
		return "KRB_AP_ERR_BADADDR"
	case errorcode.KRB_AP_ERR_BADVERSION:
		return "KRB_AP_ERR_BADVERSION"
	case errorcode.KRB_AP_ERR_MSG_TYPE:
		return "KRB_AP_ERR_MSG_TYPE"
	case errorcode.KRB_AP_ERR_MODIFIED:
		return "KRB_AP_ERR_MODIFIED"
	case errorcode.KRB_AP_ERR_BADORDER:
		return "KRB_AP_ERR_BADORDER"
	case errorcode.KRB_AP_ERR_BADKEYVER:
		return "KRB_AP_ERR_BADKEYVER"
	case errorcode.KRB_AP_ERR_NOKEY:
		return "KRB_AP_ERR_NOKEY"
	case errorcode.KRB_AP_ERR_MUT_FAIL:
		return "KRB_AP_ERR_MUT_FAIL"
	case errorcode.KRB_AP_ERR_BADDIRECTION:
		return "KRB_AP_ERR_BADDIRECTION"
	case errorcode.KRB_AP_ERR_METHOD:
		return "KRB_AP_ERR_METHOD"
	case errorcode.KRB_AP_ERR_BADSEQ:
		return "KRB_AP_ERR_BADSEQ"
	case errorcode.KRB_AP_ERR_INAPP_CKSUM:
		return "KRB_AP_ERR_INAPP_CKSUM"
	case errorcode.KRB_AP_PATH_NOT_ACCEPTED:
		return "KRB_AP_PATH_NOT_ACCEPTED"
	case errorcode.KRB_ERR_RESPONSE_TOO_BIG:
		return "KRB_ERR_RESPONSE_TOO_BIG"
	case errorcode.KRB_ERR_GENERIC:
		return "KRB_ERR_GENERIC"
	case errorcode.KRB_ERR_FIELD_TOOLONG:
		return "KRB_ERR_FIELD_TOOLONG"
	default:
		return ""
	}
}

// ReplyReason extracts a redacted KRB5 error code name when data is a KRB-ERROR reply.
func ReplyReason(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var reply messages.KRBError
	if reply.Unmarshal(data) != nil {
		return ""
	}
	return ErrorReason(reply.ErrorCode)
}

// ObserveError annotates err with a redacted KRB5 error code when err wraps a messages.KRBError.
func ObserveError(err error) error {
	if err == nil {
		return nil
	}
	if krbErr, ok := errors.AsType[messages.KRBError](err); ok {
		if reason := ErrorReason(krbErr.ErrorCode); reason != "" {
			return observe.WithReason(err, reason) //nolint:wrapcheck // Preserve the underlying KRB5 error with a redacted observation reason.
		}
	}
	return err
}
