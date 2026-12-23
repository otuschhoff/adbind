package kdc

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// ErrorReason returns the redacted RFC 4120 symbolic name for a KRB5 error code.
func ErrorReason(code int32) string {
	if code == errorcode.KDC_ERR_NONE {
		return ""
	}
	if reason, ok := krbErrorReasons[code]; ok {
		return reason
	}
	if code > 0 {
		return fmt.Sprintf("KRB_ERR_%d", code)
	}
	return ""
}

//nolint:gochecknoglobals // Immutable RFC 4120 KRB5 error-code lookup table.
var krbErrorReasons = map[int32]string{
	errorcode.KDC_ERR_NAME_EXP:             "KDC_ERR_NAME_EXP",
	errorcode.KDC_ERR_SERVICE_EXP:          "KDC_ERR_SERVICE_EXP",
	errorcode.KDC_ERR_BAD_PVNO:             "KDC_ERR_BAD_PVNO",
	errorcode.KDC_ERR_C_OLD_MAST_KVNO:      "KDC_ERR_C_OLD_MAST_KVNO",
	errorcode.KDC_ERR_S_OLD_MAST_KVNO:      "KDC_ERR_S_OLD_MAST_KVNO",
	errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN:  "KDC_ERR_C_PRINCIPAL_UNKNOWN",
	errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN:  "KDC_ERR_S_PRINCIPAL_UNKNOWN",
	errorcode.KDC_ERR_PRINCIPAL_NOT_UNIQUE: "KDC_ERR_PRINCIPAL_NOT_UNIQUE",
	errorcode.KDC_ERR_NULL_KEY:             "KDC_ERR_NULL_KEY",
	errorcode.KDC_ERR_CANNOT_POSTDATE:      "KDC_ERR_CANNOT_POSTDATE",
	errorcode.KDC_ERR_NEVER_VALID:          "KDC_ERR_NEVER_VALID",
	errorcode.KDC_ERR_POLICY:               "KDC_ERR_POLICY",
	errorcode.KDC_ERR_BADOPTION:            "KDC_ERR_BADOPTION",
	errorcode.KDC_ERR_ETYPE_NOSUPP:         "KDC_ERR_ETYPE_NOSUPP",
	errorcode.KDC_ERR_SUMTYPE_NOSUPP:       "KDC_ERR_SUMTYPE_NOSUPP",
	errorcode.KDC_ERR_PADATA_TYPE_NOSUPP:   "KDC_ERR_PADATA_TYPE_NOSUPP",
	errorcode.KDC_ERR_TRTYPE_NOSUPP:        "KDC_ERR_TRTYPE_NOSUPP",
	errorcode.KDC_ERR_CLIENT_REVOKED:       "KDC_ERR_CLIENT_REVOKED",
	errorcode.KDC_ERR_SERVICE_REVOKED:      "KDC_ERR_SERVICE_REVOKED",
	errorcode.KDC_ERR_TGT_REVOKED:          "KDC_ERR_TGT_REVOKED",
	errorcode.KDC_ERR_CLIENT_NOTYET:        "KDC_ERR_CLIENT_NOTYET",
	errorcode.KDC_ERR_SERVICE_NOTYET:       "KDC_ERR_SERVICE_NOTYET",
	errorcode.KDC_ERR_KEY_EXPIRED:          "KDC_ERR_KEY_EXPIRED",
	errorcode.KDC_ERR_PREAUTH_FAILED:       "KDC_ERR_PREAUTH_FAILED",
	errorcode.KDC_ERR_PREAUTH_REQUIRED:     "KDC_ERR_PREAUTH_REQUIRED",
	errorcode.KDC_ERR_SERVER_NOMATCH:       "KDC_ERR_SERVER_NOMATCH",
	errorcode.KDC_ERR_MUST_USE_USER2USER:   "KDC_ERR_MUST_USE_USER2USER",
	errorcode.KDC_ERR_PATH_NOT_ACCEPTED:    "KDC_ERR_PATH_NOT_ACCEPTED",
	errorcode.KDC_ERR_SVC_UNAVAILABLE:      "KDC_ERR_SVC_UNAVAILABLE",
	errorcode.KDC_ERR_WRONG_REALM:          "KDC_ERR_WRONG_REALM",
	errorcode.KRB_AP_ERR_BAD_INTEGRITY:     "KRB_AP_ERR_BAD_INTEGRITY",
	errorcode.KRB_AP_ERR_TKT_EXPIRED:       "KRB_AP_ERR_TKT_EXPIRED",
	errorcode.KRB_AP_ERR_TKT_NYV:           "KRB_AP_ERR_TKT_NYV",
	errorcode.KRB_AP_ERR_REPEAT:            "KRB_AP_ERR_REPEAT",
	errorcode.KRB_AP_ERR_NOT_US:            "KRB_AP_ERR_NOT_US",
	errorcode.KRB_AP_ERR_BADMATCH:          "KRB_AP_ERR_BADMATCH",
	errorcode.KRB_AP_ERR_SKEW:              "KRB_AP_ERR_SKEW",
	errorcode.KRB_AP_ERR_BADADDR:           "KRB_AP_ERR_BADADDR",
	errorcode.KRB_AP_ERR_BADVERSION:        "KRB_AP_ERR_BADVERSION",
	errorcode.KRB_AP_ERR_MSG_TYPE:          "KRB_AP_ERR_MSG_TYPE",
	errorcode.KRB_AP_ERR_MODIFIED:          "KRB_AP_ERR_MODIFIED",
	errorcode.KRB_AP_ERR_BADORDER:          "KRB_AP_ERR_BADORDER",
	errorcode.KRB_AP_ERR_BADKEYVER:         "KRB_AP_ERR_BADKEYVER",
	errorcode.KRB_AP_ERR_NOKEY:             "KRB_AP_ERR_NOKEY",
	errorcode.KRB_AP_ERR_MUT_FAIL:          "KRB_AP_ERR_MUT_FAIL",
	errorcode.KRB_AP_ERR_BADDIRECTION:      "KRB_AP_ERR_BADDIRECTION",
	errorcode.KRB_AP_ERR_METHOD:            "KRB_AP_ERR_METHOD",
	errorcode.KRB_AP_ERR_BADSEQ:            "KRB_AP_ERR_BADSEQ",
	errorcode.KRB_AP_ERR_INAPP_CKSUM:       "KRB_AP_ERR_INAPP_CKSUM",
	errorcode.KRB_AP_PATH_NOT_ACCEPTED:     "KRB_AP_PATH_NOT_ACCEPTED",
	errorcode.KRB_ERR_RESPONSE_TOO_BIG:     "KRB_ERR_RESPONSE_TOO_BIG",
	errorcode.KRB_ERR_GENERIC:              "KRB_ERR_GENERIC",
	errorcode.KRB_ERR_FIELD_TOOLONG:        "KRB_ERR_FIELD_TOOLONG",
}

// ReplyReason extracts a redacted KRB5 error code name when data is a KRB-ERROR reply.
func ReplyReason(data []byte) string {
	if reply := parseKRBError(data); reply != nil {
		return ErrorReason(reply.ErrorCode)
	}
	return ""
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
	if krbPtr, ok := errors.AsType[*messages.KRBError](err); ok && krbPtr != nil {
		if reason := ErrorReason(krbPtr.ErrorCode); reason != "" {
			return observe.WithReason(err, reason) //nolint:wrapcheck // Preserve the underlying KRB5 error with a redacted observation reason.
		}
	}
	return err
}
