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
	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	vendorkeytab "github.com/otuschhoff/gokrb5/v8/keytab"
)

type Source string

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

type Identity struct {
	Source           Source
	Principal, Realm string
}

type PrincipalMethod string

const (
	PrincipalExplicit       PrincipalMethod = "explicit"
	PrincipalSelectorMethod PrincipalMethod = "selector"
	PrincipalSource         PrincipalMethod = "source"
)

type PrincipalAttempt struct {
	Method PrincipalMethod
	Cause  error
}

type SourceAttempt struct {
	Source     Source
	Cause      error
	Principals []PrincipalAttempt
}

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
	realm = strings.ToUpper(realm)
	if principal != "" {
		if len(principal) > 1024 || strings.ContainsAny(principal, "\\\x00\r\n\t ") {
			return "", "", fmt.Errorf("invalid Kerberos principal")
		}
		if separator := strings.LastIndex(principal, "@"); separator >= 0 {
			supplied := strings.ToUpper(principal[separator+1:])
			if supplied == "" || (realm != "" && realm != supplied) {
				return "", "", fmt.Errorf("principal and configured realm disagree")
			}
			principal, realm = principal[:separator], supplied
		}
		if principal == "" || strings.Contains(principal, "@") {
			return "", "", fmt.Errorf("invalid Kerberos principal")
		}
		for _, component := range strings.Split(principal, "/") {
			if component == "" {
				return "", "", fmt.Errorf("empty Kerberos principal component")
			}
		}
		if realm == "" {
			return "", "", fmt.Errorf("explicit principal requires a realm")
		}
	}
	if len(realm) > 254 {
		return "", "", fmt.Errorf("invalid Kerberos realm")
	}
	for _, character := range realm {
		if character < '!' || character > '~' || strings.ContainsRune(`/\@:`, character) {
			return "", "", fmt.Errorf("invalid Kerberos realm")
		}
	}
	return principal, realm, nil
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
	default:
		return "", fmt.Errorf("unknown Kerberos credential source")
	}
}

func choosePrincipal(ctx context.Context, source Source, actual string, entries []keytab.EntryMetadata, options Options) (answer string, history []PrincipalAttempt, resultErr error) {
	ctx, observed := options.Hooks.StartOperation(ctx, "principal_selection")
	defer func() { observed(resultErr) }()
	var attempts []PrincipalAttempt
	var causes []error
	for _, method := range options.PrincipalMethods {
		if err := ctx.Err(); err != nil {
			return "", attempts, err
		}
		started := time.Now()
		var principal string
		var err error
		switch method {
		case PrincipalExplicit:
			principal = options.Principal
			if principal == "" {
				continue
			}
		case PrincipalSelectorMethod:
			if source != SourceKeytab || options.PrincipalSelector == nil {
				continue
			}
			detached := slices.Clone(entries)
			for i := range detached {
				detached[i].Components = slices.Clone(detached[i].Components)
			}
			principal, err = options.PrincipalSelector(ctx, detached)
		case PrincipalSource:
			if source == SourceKeytab {
				distinct := make(map[string]bool)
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
					err = fmt.Errorf("keytab principal is absent or ambiguous; provide a principal or selector")
				}
			} else {
				principal = actual
			}
		}
		if err == nil {
			username, realm, normalizeErr := normalizeIdentity(principal, options.Realm)
			err = normalizeErr
			if err == nil && (username == "" || realm == "") {
				err = fmt.Errorf("principal method returned no identity")
			}
			principal = username + "@" + realm
			if err == nil && options.Principal != "" && principal != options.Principal {
				err = fmt.Errorf("discovered principal differs from explicit principal constraint")
			}
			if err == nil && source == SourceKeytab {
				_, err = keytabfile.SelectPrincipal(entries, principal, "", realm)
			}
			if err == nil && source != SourceKeytab {
				actualUser, actualRealm, actualErr := normalizeIdentity(actual, options.Realm)
				if actualErr != nil || actualUser+"@"+actualRealm != principal {
					err = errors.Join(actualErr, fmt.Errorf("source default principal differs from selected principal"))
				}
			}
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
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snapshot := &fileSnapshot{identity: Identity{Source: source}}
	defer func() {
		if err != nil {
			snapshot.erase()
		}
	}()
	var principal string
	if source == SourceKeytab {
		snapshot.keytab, err = keytabfile.Load(path)
		if err != nil {
			return nil, err
		}
		principal, snapshot.principals, err = choosePrincipal(ctx, source, "", keytabfile.Metadata(snapshot.keytab), options)
		if err != nil {
			return nil, err
		}
	} else if source == SourcePassword {
		principal, snapshot.principals, err = choosePrincipal(ctx, source, options.Principal, nil, options)
		if err != nil {
			return nil, err
		}
	} else {
		body, readErr := fileguard.ReadPrivateFile(path, 1<<20)
		if readErr != nil {
			return nil, readErr
		}
		defer clear(body)
		snapshot.digest = sha256.Sum256(body)
		snapshot.cache = &credentials.CCache{}
		if err := snapshot.cache.Unmarshal(body); err != nil {
			return nil, fmt.Errorf("invalid external ccache: %w", err)
		}
		principal = strings.Join(snapshot.cache.GetClientPrincipalName().NameString, "/") + "@" + snapshot.cache.GetClientRealm()
		principal, snapshot.principals, err = choosePrincipal(ctx, source, principal, nil, options)
		if err != nil {
			return nil, err
		}
	}
	username, realm, err := normalizeIdentity(principal, options.Realm)
	if err != nil {
		return nil, fmt.Errorf("credential source identity invalid: %w", err)
	}
	if username == "" || realm == "" {
		return nil, fmt.Errorf("credential source has no principal or realm")
	}
	snapshot.identity.Principal, snapshot.identity.Realm = username+"@"+realm, realm
	if source == SourceCCache && options.Principal != "" && options.Principal != snapshot.identity.Principal {
		return nil, fmt.Errorf("external ccache default principal differs from explicit principal")
	}
	if source == SourceKeytab {
		if _, err := keytabfile.SelectPrincipal(keytabfile.Metadata(snapshot.keytab), snapshot.identity.Principal, "", realm); err != nil {
			return nil, err
		}
		body, err := snapshot.keytab.Marshal()
		if err != nil {
			return nil, err
		}
		snapshot.digest = sha256.Sum256(body)
		clear(body)
	} else if source == SourcePassword {
		// Each owner has one immutable password and a private cache.
		snapshot.digest = sha256.Sum256([]byte(string(source) + ":" + snapshot.identity.Principal))
	} else {
		if _, err := credential.CacheExpiry(snapshot.cache, time.Now()); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return snapshot, nil
}
