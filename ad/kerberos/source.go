package kerberos

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/internal/fileguard"
	"github.com/otuschhoff/adbind/ad/internal/keytabfile"
	"github.com/otuschhoff/adbind/ad/internal/krbidentity"
	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	vendorkeytab "github.com/otuschhoff/gokrb5/v8/keytab"
)

// Source identifies how Kerberos credentials are obtained.
type Source string

// Credential sources supported by discovery, including automatic selection.
const (
	SourceAuto     Source = ""
	SourceKeytab   Source = "keytab"
	SourceCCache   Source = "ccache"
	SourceSSPI     Source = "sspi"
	SourcePassword Source = "password"
)

// PrincipalSelector receives detached, nonsecret keytab metadata. It must
// return a fully qualified principal present in the file, honor its caller's
// operation bound, be concurrency-safe and not reenter the credential owner.
type PrincipalSelector func(context.Context, []keytab.EntryMetadata) (string, error)

// Identity describes the selected credential source and Kerberos principal.
type Identity struct {
	Source           Source
	Principal, Realm string
}

// PrincipalMethod identifies how a candidate principal is obtained.
type PrincipalMethod string

// Principal discovery methods supported by a credential source.
const (
	PrincipalExplicit       PrincipalMethod = "explicit"
	PrincipalSelectorMethod PrincipalMethod = "selector"
	PrincipalSource         PrincipalMethod = "source"
)

// PrincipalAttempt records a principal discovery method and its failure, if any.
type PrincipalAttempt struct {
	Method PrincipalMethod
	Cause  error
}

// SourceAttempt records a credential source evaluation and its principal attempts.
type SourceAttempt struct {
	Source     Source
	Cause      error
	Principals []PrincipalAttempt
}

// SourceStatus describes initial discovery and the identity pinned by its success.
type SourceStatus struct {
	Pinned   bool
	Identity Identity
	Attempts []SourceAttempt
}

// SourceStatus returns detached initial discovery diagnostics, including failed
// methods preceding a successful fallback. Explicit constraints always apply.
func (owner *Credentials) SourceStatus() SourceStatus {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	result := SourceStatus{Pinned: owner.selected, Attempts: slices.Clone(owner.attempts)}
	for i := range result.Attempts {
		result.Attempts[i].Principals = slices.Clone(result.Attempts[i].Principals)
	}
	if owner.selected {
		result.Identity = Identity{Source: owner.source, Principal: owner.username + "@" + owner.realm, Realm: owner.realm}
	}
	return result
}

func sourceMethods(options Options) ([]Source, error) {
	methods := options.SourceMethods
	if methods == nil {
		methods = []Source{SourceKeytab, SourceCCache, SourceSSPI}
		if options.Source == SourcePassword {
			methods = []Source{SourcePassword}
		}
	}
	seen := make(map[Source]bool)
	for _, method := range methods {
		if (method != SourceKeytab && method != SourceCCache && method != SourceSSPI && method != SourcePassword) || seen[method] {
			return nil, fmt.Errorf("invalid or duplicate credential source method")
		}
		seen[method] = true
	}
	if options.Source != SourceAuto {
		if options.Source != SourceKeytab && options.Source != SourceCCache && options.Source != SourceSSPI && options.Source != SourcePassword {
			return nil, fmt.Errorf("unknown Kerberos credential source")
		}
		if !slices.Contains(methods, options.Source) {
			return []Source{}, nil
		}
		return []Source{options.Source}, nil
	}
	return slices.Clone(methods), nil
}

func principalMethods(methods []PrincipalMethod) ([]PrincipalMethod, error) {
	if methods == nil {
		methods = []PrincipalMethod{PrincipalExplicit, PrincipalSelectorMethod, PrincipalSource}
	}
	seen := make(map[PrincipalMethod]bool)
	for _, method := range methods {
		if (method != PrincipalExplicit && method != PrincipalSelectorMethod && method != PrincipalSource) || seen[method] {
			return nil, fmt.Errorf("invalid or duplicate principal discovery method")
		}
		seen[method] = true
	}
	return slices.Clone(methods), nil
}

func normalizeIdentity(principal, realm string) (string, string, error) {
	return krbidentity.Normalize(principal, realm) //nolint:wrapcheck // Preserve the original identity validation error.
}

func cachePath(name string) (string, error) {
	name = strings.TrimPrefix(name, "FILE:")
	if !filepath.IsAbs(name) {
		return "", fmt.Errorf("external ccache requires an absolute FILE cache path; other cache types are unsupported")
	}
	return name, nil
}

func sourcePath(source Source, options Options, environment string) (string, error) {
	switch source {
	case SourcePassword:
		return "", nil
	case SourceKeytab:
		if options.Keytab == "" || options.KDCProvider == nil {
			return "", fmt.Errorf("%w: keytab path or KDC provider not configured", ErrUnavailable)
		}
		return options.Keytab, nil
	case SourceCCache:
		name := options.CCache
		if name == "" {
			name = environment
		}
		if name == "" {
			return "", fmt.Errorf("%w: FILE cache not configured", ErrUnavailable)
		}
		return cachePath(name)
	case SourceSSPI:
		if runtime.GOOS != "windows" {
			return "", fmt.Errorf("%w: SSPI requires Windows", ErrUnavailable)
		}
		return "", nil
	case SourceAuto:
		// Automatic selection must resolve to a concrete source first.
	}
	return "", fmt.Errorf("unknown Kerberos credential source")
}

func choosePrincipal(ctx context.Context, source Source, actual string, entries []keytab.EntryMetadata, options Options) (_ string, _ []PrincipalAttempt, resultErr error) {
	ctx, observed := options.Hooks.StartOperation(ctx, "principal_selection")
	defer func() { observed(resultErr) }()
	var attempts []PrincipalAttempt
	var causes []error
	for _, method := range options.PrincipalMethods {
		if err := ctx.Err(); err != nil {
			return "", attempts, err //nolint:wrapcheck // Preserve the caller's cancellation sentinel.
		}
		started := time.Now()
		principal, attempted, err := principalCandidate(ctx, method, source, actual, entries, options)
		if !attempted {
			continue
		}
		if err == nil {
			principal, err = validatePrincipal(source, principal, actual, entries, options)
		}
		err = errors.Join(err, ctx.Err())
		options.Hooks.Completed(ctx, "principal_discovery", started, err)
		attempts = append(attempts, PrincipalAttempt{Method: method, Cause: err})
		if err == nil {
			return principal, attempts, nil
		}
		causes = append(causes, fmt.Errorf("%s principal method: %w", method, err))
	}
	return "", attempts, errors.Join(append([]error{fmt.Errorf("%w: no enabled principal method succeeded", ErrUnavailable)}, causes...)...)
}

func principalCandidate(
	ctx context.Context,
	method PrincipalMethod,
	source Source,
	actual string,
	entries []keytab.EntryMetadata,
	options Options,
) (string, bool, error) {
	switch method {
	case PrincipalExplicit:
		return options.Principal, options.Principal != "", nil
	case PrincipalSelectorMethod:
		if source != SourceKeytab || options.PrincipalSelector == nil {
			return "", false, nil
		}
		detached := slices.Clone(entries)
		for i := range detached {
			detached[i].Components = slices.Clone(detached[i].Components)
		}
		principal, err := options.PrincipalSelector(ctx, detached)
		return principal, true, err
	case PrincipalSource:
		if source == SourceKeytab {
			principal, err := keytabDefaultPrincipal(entries, options)
			return principal, true, err
		}
		return actual, true, nil
	default:
		return "", true, nil
	}
}

func keytabDefaultPrincipal(entries []keytab.EntryMetadata, options Options) (string, error) {
	distinct := make(map[string]bool)
	var principal string
	for _, entry := range entries {
		name := strings.Join(entry.Components, "/") + "@" + strings.ToUpper(entry.Realm)
		if options.Realm != "" && !strings.EqualFold(entry.Realm, options.Realm) {
			continue
		}
		if options.Principal != "" && name != options.Principal {
			continue
		}
		distinct[name] = true
		principal = name
	}
	if len(distinct) != 1 {
		return "", fmt.Errorf("keytab principal is absent or ambiguous; provide a principal or selector")
	}
	return principal, nil
}

func validatePrincipal(source Source, principal, actual string, entries []keytab.EntryMetadata, options Options) (string, error) {
	username, realm, err := normalizeIdentity(principal, options.Realm)
	if err != nil {
		return "", err
	}
	if username == "" || realm == "" {
		return "", fmt.Errorf("principal method returned no identity")
	}
	principal = username + "@" + realm
	if options.Principal != "" && principal != options.Principal {
		return "", fmt.Errorf("discovered principal differs from explicit principal constraint")
	}
	if source == SourceKeytab {
		_, selectErr := keytabfile.SelectPrincipal(entries, principal, "", realm)
		return principal, selectErr //nolint:wrapcheck // Keep keytab selection errors intact for discovery diagnostics.
	}
	actualUser, actualRealm, actualErr := normalizeIdentity(actual, options.Realm)
	if actualErr != nil || actualUser+"@"+actualRealm != principal {
		return "", errors.Join(actualErr, fmt.Errorf("source default principal differs from selected principal"))
	}
	return principal, nil
}

type fileSnapshot struct {
	keytab     *vendorkeytab.Keytab
	cache      *credentials.CCache
	digest     [32]byte
	identity   Identity
	principals []PrincipalAttempt
}

func (snapshot *fileSnapshot) erase() {
	keytabfile.Erase(snapshot.keytab)
	credential.EraseCredentialExport(snapshot.cache)
}

func loadSource(ctx context.Context, source Source, path string, options Options) (_ *fileSnapshot, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr //nolint:wrapcheck // Preserve the caller's cancellation sentinel.
	}
	snapshot := &fileSnapshot{identity: Identity{Source: source}}
	defer func() {
		if err != nil {
			snapshot.erase()
		}
	}()
	var actual string
	var entries []keytab.EntryMetadata
	switch source {
	case SourceKeytab:
		snapshot.keytab, err = keytabfile.Load(path)
		if err != nil {
			return nil, err //nolint:wrapcheck // Preserve the keytab loader's error in source diagnostics.
		}
		entries = keytabfile.Metadata(snapshot.keytab)
	case SourcePassword:
		actual = options.Principal
	case SourceAuto, SourceCCache, SourceSSPI:
		fallthrough
	default:
		body, readErr := fileguard.ReadPrivateFile(path, 1<<20)
		if readErr != nil {
			return nil, readErr //nolint:wrapcheck // Preserve the file guard's error in source diagnostics.
		}
		defer clear(body)
		snapshot.digest = sha256.Sum256(body)
		snapshot.cache = &credentials.CCache{}
		if parseErr := snapshot.cache.Unmarshal(body); parseErr != nil {
			return nil, fmt.Errorf("invalid external ccache: %w", parseErr)
		}
		actual = strings.Join(snapshot.cache.GetClientPrincipalName().NameString, "/") + "@" + snapshot.cache.GetClientRealm()
	}
	principal, attempts, err := choosePrincipal(ctx, source, actual, entries, options)
	snapshot.principals = attempts
	if err != nil {
		return nil, err
	}
	if err = snapshot.finalize(principal, options); err != nil {
		return nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr //nolint:wrapcheck // Preserve the caller's cancellation sentinel.
	}
	return snapshot, nil
}

func (snapshot *fileSnapshot) finalize(principal string, options Options) error {
	username, realm, err := normalizeIdentity(principal, options.Realm)
	if err != nil {
		return fmt.Errorf("credential source identity invalid: %w", err)
	}
	if username == "" || realm == "" {
		return fmt.Errorf("credential source has no principal or realm")
	}
	snapshot.identity.Principal, snapshot.identity.Realm = username+"@"+realm, realm
	source := snapshot.identity.Source
	if source == SourceCCache && options.Principal != "" && options.Principal != snapshot.identity.Principal {
		return fmt.Errorf("external ccache default principal differs from explicit principal")
	}
	switch source {
	case SourceKeytab:
		if _, err := keytabfile.SelectPrincipal(keytabfile.Metadata(snapshot.keytab), snapshot.identity.Principal, "", realm); err != nil {
			return err //nolint:wrapcheck // Preserve the keytab selection error in source diagnostics.
		}
		body, err := snapshot.keytab.Marshal()
		if err != nil {
			return err //nolint:wrapcheck // Preserve the keytab serialization error in source diagnostics.
		}
		snapshot.digest = sha256.Sum256(body)
		clear(body)
	case SourcePassword:
		// Each owner has one immutable password and a private cache.
		snapshot.digest = sha256.Sum256([]byte(string(source) + ":" + snapshot.identity.Principal))
	case SourceAuto, SourceCCache, SourceSSPI:
		fallthrough
	default:
		if _, err := credential.CacheExpiry(snapshot.cache, time.Now()); err != nil {
			return err //nolint:wrapcheck // Preserve the cache expiry error in source diagnostics.
		}
	}
	return nil
}
