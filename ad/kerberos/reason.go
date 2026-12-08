package kerberos

import (
	"errors"
	"os"

	"github.com/otuschhoff/adbind/ad/internal/kdc"
	"github.com/otuschhoff/adbind/ad/observe"
)

func ccacheObserveError(err error) error {
	if err == nil {
		return nil
	}
	var reasoned observe.Reasoner
	if errors.As(err, &reasoned) && reasoned.ObserveReason() != "" {
		return err
	}
	reason := ccacheErrorReason(err)
	if reason == "" {
		return err
	}
	return observe.WithReason(err, reason) //nolint:wrapcheck // Preserve the underlying error with a redacted observation reason.
}

func ccacheErrorReason(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case errors.Is(err, ErrCCacheConflict):
		return "conflict"
	case errors.Is(err, ErrCCacheUnsafe):
		return "unsafe_path"
	case errors.Is(err, ErrCCachePrincipalMismatch):
		return "principal_mismatch"
	case errors.Is(err, ErrCCacheUnsupported):
		return "unsupported_cache"
	case errors.Is(err, ErrCCacheInvalid):
		return "invalid_cache"
	case errors.Is(err, ErrCCachePublish), errors.Is(err, ErrCCacheIntegrity):
		return "publish_failed"
	case errors.Is(err, ErrCCacheExists):
		return "already_exists"
	case errors.Is(err, ErrCCacheDestination):
		return "invalid_destination"
	case errors.Is(err, ErrCapacity):
		return "capacity_exceeded"
	case errors.Is(err, ErrClosed):
		return "closed"
	case errors.Is(err, ErrCredentialsChanged):
		return "credentials_changed"
	case errors.Is(err, ErrExpired):
		return "expired"
	default:
		return ""
	}
}

func kerberosObserveError(err error) error {
	if err == nil {
		return nil
	}
	annotated := kdc.ObserveError(err)
	var reasoned observe.Reasoner
	if errors.As(annotated, &reasoned) && reasoned.ObserveReason() != "" {
		return annotated //nolint:wrapcheck // Preserve the underlying Kerberos error with its redacted observation reason.
	}
	switch {
	case errors.Is(err, ErrExpired):
		return observe.WithReason(err, "expired") //nolint:wrapcheck // Preserve ErrExpired with a redacted observation reason.
	case errors.Is(err, ErrAuthentication):
		return observe.WithReason(err, "authentication_failed") //nolint:wrapcheck // Preserve ErrAuthentication with a redacted observation reason.
	case errors.Is(err, ErrUnavailable):
		return observe.WithReason(err, "source_unavailable") //nolint:wrapcheck // Preserve ErrUnavailable with a redacted observation reason.
	default:
		return ccacheObserveError(err)
	}
}
