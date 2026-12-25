package reconfigure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

const maxReloadInputBytes = 1 << 20

// FileSource creates a source that validates configuration on each read.
func FileSource(appLogger *logging.Logger, path string, override func(*config.Config), topology func() any) Source {
	return fileSource(appLogger, path, override, topology, false)
}

// LinuxFileSource validates inputs using the daemon identity on every read.
// Topology changes trigger preparation of a new immutable native generation.
func LinuxFileSource(appLogger *logging.Logger, path string, override func(*config.Config), topology func() any) Source {
	return fileSource(appLogger, path, override, topology, true)
}

func fileSource(appLogger *logging.Logger, path string, override func(*config.Config), topology func() any, linux bool) Source {
	return func(ctx context.Context) (Snapshot, error) {
		if ctx == nil {
			return Snapshot{}, errors.New("begin reload snapshot requires context")
		}
		if err := ctx.Err(); err != nil {
			return Snapshot{}, fmt.Errorf("begin reload snapshot: %w", err)
		}
		cfg, err := loadReloadConfig(appLogger, path, linux)
		if err != nil {
			return Snapshot{}, err
		}
		if override != nil {
			override(cfg)
		}
		if credentialErr := cfg.RequireCredentialBackend(); credentialErr != nil {
			return Snapshot{}, fmt.Errorf("validate reload credential backend: %w", credentialErr)
		}
		snapshot, err := fingerprintReload(ctx, appLogger, cfg, linux, topology)
		if err != nil {
			return Snapshot{}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Snapshot{}, fmt.Errorf("finish reload snapshot: %w", ctxErr)
		}
		return snapshot, nil
	}
}

func loadReloadConfig(appLogger *logging.Logger, path string, linux bool) (*config.Config, error) {
	var cfg *config.Config
	var err error
	if linux {
		body, readErr := netutil.ReadControlledFile(path, maxReloadInputBytes)
		if readErr != nil {
			return nil, fmt.Errorf("read controlled reload configuration: %w", readErr)
		}
		cfg, err = config.ParseRuntimeConfigPlan(appLogger, body)
		clear(body)
	} else {
		cfg, err = config.LoadConfigPlan(appLogger, path)
	}
	if err != nil {
		return nil, fmt.Errorf("load reload configuration: %w", err)
	}
	return cfg, nil
}

func hashReloadConfig(digest hash.Hash, cfg *config.Config) error {
	body, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode reload configuration fingerprint input: %w", err)
	}
	defer clear(body)
	digest.Write(body)
	if cfg.AutomountSyncEnabled() {
		policy, policyErr := cfg.EffectiveAutomountSync()
		if policyErr != nil {
			return fmt.Errorf("resolve reload automount policy: %w", policyErr)
		}
		policyBody, policyMarshalErr := json.Marshal(policy)
		if policyMarshalErr != nil {
			return fmt.Errorf("encode reload automount policy: %w", policyMarshalErr)
		}
		digest.Write(policyBody)
	}
	if cfg.Kerberos != nil && cfg.Kerberos.JoinIdentity != nil {
		binding, bindingErr := json.Marshal(cfg.Kerberos.JoinIdentity)
		if bindingErr != nil {
			return fmt.Errorf("encode reload join identity: %w", bindingErr)
		}
		digest.Write(binding)
	}
	return nil
}

type reloadInputs struct {
	paths            []string
	restart, private map[string]bool
}

func collectReloadInputs(cfg *config.Config, linux bool) (reloadInputs, error) {
	var err error
	inputs := reloadInputs{restart: make(map[string]bool), private: make(map[string]bool)}
	paths := []string{}
	if cfg.Kerberos != nil {
		paths = append(paths, cfg.Kerberos.Keytab)
	}
	if cfg.LDAP.TLSCAFile != "" {
		paths = append(paths, cfg.LDAP.TLSCAFile)
	}
	if linux || cfg.Profile() == config.WindowsProxyProfile {
		paths, err = appendProxyReloadInputs(cfg, linux, paths, inputs.restart, inputs.private)
		if err != nil {
			return reloadInputs{}, err
		}
	}
	inputs.paths = paths
	return inputs, nil
}

func readReloadInput(ctx context.Context, filePath string, linux, private bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read reload inputs: %w", err)
	}
	read := netutil.ReadRegularFile
	if linux {
		read = netutil.ReadTrustedFile
		if private {
			read = netutil.ReadPrivateFile
		}
		if err := netutil.ValidateOwnedParents(filePath); err != nil {
			return nil, fmt.Errorf("validate reload input parent ownership: %w", err)
		}
	}
	body, err := read(filePath, maxReloadInputBytes)
	if err != nil {
		return nil, fmt.Errorf("reload input unavailable: %w", err)
	}
	return body, nil
}

func (inputs reloadInputs) hashFiles(ctx context.Context, cfg *config.Config, linux bool, digest, restartDigest hash.Hash) (*config.Config, []byte, error) {
	seenPaths := make(map[string]bool, len(inputs.paths))
	var caBody []byte
	for _, filePath := range inputs.paths {
		if seenPaths[filePath] {
			continue
		}
		seenPaths[filePath] = true
		nextCfg, nextCA, err := inputs.hashSingleFile(ctx, cfg, linux, filePath, digest, restartDigest)
		if err != nil {
			return nil, nil, err
		}
		cfg = nextCfg
		if nextCA != nil {
			caBody = nextCA
		}
	}
	return cfg, caBody, nil
}

func (inputs reloadInputs) hashSingleFile(
	ctx context.Context,
	cfg *config.Config,
	linux bool,
	filePath string,
	digest, restartDigest hash.Hash,
) (*config.Config, []byte, error) {
	body, err := readReloadInput(ctx, filePath, linux, inputs.private[filePath])
	if err != nil {
		return nil, nil, err
	}
	// Always wipe private keytab/TLS key bytes on every return path.
	defer clear(body)
	fileHash := sha256.Sum256(body)
	digest.Write(fileHash[:])
	if inputs.restart[filePath] {
		restartDigest.Write(fileHash[:])
	}
	var caBody []byte
	if filePath == cfg.LDAP.TLSCAFile {
		caBody = bytes.Clone(body)
	}
	if isReloadKeytab(cfg, linux, filePath) {
		resolved, identity, proxyErr := resolveReloadKeytab(cfg, body)
		if proxyErr != nil {
			return nil, nil, proxyErr
		}
		cfg = resolved
		digest.Write(identity)
	}
	return cfg, caBody, nil
}

func isReloadKeytab(cfg *config.Config, linux bool, filePath string) bool {
	return (linux || cfg.Profile() == config.WindowsProxyProfile) && cfg.Kerberos != nil && filePath == cfg.Kerberos.Keytab
}

func fingerprintReload(ctx context.Context, appLogger *logging.Logger, cfg *config.Config, linux bool, topology func() any) (Snapshot, error) {
	hash := sha256.New()
	restartHash := sha256.New()
	if err := hashReloadConfig(hash, cfg); err != nil {
		return Snapshot{}, err
	}
	inputs, err := collectReloadInputs(cfg, linux)
	if err != nil {
		return Snapshot{}, err
	}
	cfg, caBody, err := inputs.hashFiles(ctx, cfg, linux, hash, restartHash)
	if err != nil {
		return Snapshot{}, err
	}
	trust, err := ldaptransport.NewTrustFromPEM(appLogger, ldaptransport.Policy{Protection: cfg.LDAP.Protection, CAFile: cfg.LDAP.TLSCAFile, Revocation: cfg.LDAP.TLSRevocation}, caBody)
	if err != nil {
		return Snapshot{}, fmt.Errorf("prepare reload LDAP trust: %w", err)
	}
	cfg = cfg.WithLDAPTrust(trust)
	trustHash := trust.Fingerprint()
	hash.Write(trustHash[:])
	if topology != nil {
		body, err := json.Marshal(topology())
		if err != nil || len(body) > maxReloadInputBytes {
			return Snapshot{}, errors.New("invalid bounded topology snapshot")
		}
		hash.Write(body)
	}
	var identity [32]byte
	var restartIdentity [32]byte
	hash.Sum(identity[:0])
	if len(inputs.restart) != 0 {
		restartHash.Sum(restartIdentity[:0])
	}
	return Snapshot{Config: cfg.Snapshot(), Fingerprint: identity, RestartFingerprint: restartIdentity}, nil
}

func resolveReloadKeytab(cfg *config.Config, body []byte) (*config.Config, []byte, error) {
	kt := keytab.New()
	parseErr := kt.Unmarshal(body)
	metadata := keytabutil.Metadata(kt)
	for _, entry := range kt.Entries {
		clear(entry.Key.KeyValue)
	}
	clear(body)
	if parseErr != nil {
		return nil, nil, errors.New("proxy reload keytab has invalid format")
	}
	hostname, err := os.Hostname()
	if err != nil {
		return nil, nil, fmt.Errorf("cannot determine machine principal hostname: %w", err)
	}
	resolved, selection, err := cfg.ResolveProxyPrincipal(hostname, metadata)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve reload machine principal: %w", err)
	}
	identity, err := json.Marshal(selection)
	if err != nil {
		return nil, nil, fmt.Errorf("encode selected reload machine identity: %w", err)
	}
	return resolved, identity, nil
}

func appendProxyReloadInputs(cfg *config.Config, linux bool, paths []string, restartInputs, privateInputs map[string]bool) ([]string, error) {
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return nil, fmt.Errorf("resolve reload proxy settings: %w", err)
	}
	if settings.KeytabPath == "" && !linux {
		return nil, errors.New("reload on Windows requires a provisioned keytab path")
	}
	if settings.KeytabPath != "" {
		privateInputs[settings.KeytabPath] = true
	}
	if settings.LDAP.Enabled && settings.LDAP.TLSCertificate != "" {
		paths = append(paths, settings.LDAP.TLSCertificate, settings.LDAP.TLSPrivateKey)
		restartInputs[settings.LDAP.TLSCertificate], restartInputs[settings.LDAP.TLSPrivateKey] = true, true
		privateInputs[settings.LDAP.TLSPrivateKey] = true
	}
	if settings.Logging.SyslogKeyFile != "" {
		privateInputs[settings.Logging.SyslogKeyFile] = true
	}
	if settings.Logging.SyslogEnabled && settings.Logging.SyslogTransport == "tls" {
		for _, path := range []string{settings.Logging.SyslogCAFile, settings.Logging.SyslogCertFile, settings.Logging.SyslogKeyFile} {
			if path != "" {
				paths = append(paths, path)
				restartInputs[path] = true
			}
		}
	}
	return paths, nil
}
