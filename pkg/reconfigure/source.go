package reconfigure

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

// FileSource creates a source that validates configuration on each read.
func FileSource(path string, override func(*config.Config), topology func() any) Source {
	return fileSource(path, override, topology, false)
}

// LinuxFileSource validates inputs using the daemon identity on every read.
// Topology changes trigger preparation of a new immutable native generation.
func LinuxFileSource(path string, override func(*config.Config), topology func() any) Source {
	return fileSource(path, override, topology, true)
}

func fileSource(path string, override func(*config.Config), topology func() any, linux bool) Source {
	return func(ctx context.Context) (Snapshot, error) {
		if err := ctx.Err(); err != nil {
			return Snapshot{}, fmt.Errorf("begin reload snapshot: %w", err)
		}
		var cfg *config.Config
		var err error
		if linux {
			body, readErr := netutil.ReadControlledFile(path, 1<<20)
			if readErr != nil {
				return Snapshot{}, fmt.Errorf("read controlled reload configuration: %w", readErr)
			}
			cfg, err = config.ParseRuntimeConfigPlan(body)
			clear(body)
		} else {
			cfg, err = config.LoadConfigPlan(path)
		}
		if err != nil {
			return Snapshot{}, fmt.Errorf("load reload configuration: %w", err)
		}
		if override != nil {
			override(cfg)
		}
		if credentialErr := cfg.RequireCredentialBackend(); credentialErr != nil {
			return Snapshot{}, fmt.Errorf("validate reload credential backend: %w", credentialErr)
		}
		hash := sha256.New()
		restartHash := sha256.New()
		restartInputs := make(map[string]bool)
		body, err := json.Marshal(cfg)
		if err != nil {
			return Snapshot{}, fmt.Errorf("encode reload configuration fingerprint input: %w", err)
		}
		hash.Write(body)
		if cfg.AutomountSyncEnabled() {
			policy, policyErr := cfg.EffectiveAutomountSync()
			if policyErr != nil {
				return Snapshot{}, fmt.Errorf("resolve reload automount policy: %w", policyErr)
			}
			policyBody, policyMarshalErr := json.Marshal(policy)
			if policyMarshalErr != nil {
				return Snapshot{}, fmt.Errorf("encode reload automount policy: %w", policyMarshalErr)
			}
			hash.Write(policyBody)
		}
		if cfg.Kerberos != nil && cfg.Kerberos.JoinIdentity != nil {
			binding, bindingErr := json.Marshal(cfg.Kerberos.JoinIdentity)
			if bindingErr != nil {
				return Snapshot{}, fmt.Errorf("encode reload join identity: %w", bindingErr)
			}
			hash.Write(binding)
		}
		for index := range body {
			body[index] = 0
		}
		paths := []string{}
		if cfg.Kerberos != nil {
			paths = append(paths, cfg.Kerberos.Keytab)
		}
		if cfg.LDAP.TLSCAFile != "" {
			paths = append(paths, cfg.LDAP.TLSCAFile)
		}
		privateInputs := make(map[string]bool)
		if linux || cfg.Profile() == config.WindowsProxyProfile {
			paths, err = appendProxyReloadInputs(cfg, linux, paths, restartInputs, privateInputs)
			if err != nil {
				return Snapshot{}, err
			}
		}
		seenPaths := make(map[string]bool)
		var caBody []byte
		for _, filePath := range paths {
			if seenPaths[filePath] {
				continue
			}
			seenPaths[filePath] = true
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Snapshot{}, fmt.Errorf("read reload inputs: %w", ctxErr)
			}
			read := netutil.ReadRegularFile
			if linux {
				read = netutil.ReadTrustedFile
				if privateInputs[filePath] {
					read = netutil.ReadPrivateFile
				}
				if validateOwnedParentsErr := netutil.ValidateOwnedParents(filePath); validateOwnedParentsErr != nil {
					return Snapshot{}, fmt.Errorf("validate reload input parent ownership: %w", validateOwnedParentsErr)
				}
			}
			body, readInputErr := read(filePath, 1<<20)
			if readInputErr != nil {
				return Snapshot{}, fmt.Errorf("reload input unavailable: %w", readInputErr)
			}
			fileHash := sha256.Sum256(body)
			hash.Write(fileHash[:])
			if restartInputs[filePath] {
				restartHash.Write(fileHash[:])
			}
			if filePath == cfg.LDAP.TLSCAFile {
				caBody = append([]byte(nil), body...)
			}
			if (linux || cfg.Profile() == config.WindowsProxyProfile) && cfg.Kerberos != nil && filePath == cfg.Kerberos.Keytab {
				resolved, identity, proxyErr := resolveReloadKeytab(cfg, body)
				if proxyErr != nil {
					return Snapshot{}, proxyErr
				}
				cfg = resolved
				hash.Write(identity)
			}
			clear(body)
		}
		trust, err := ldaptransport.NewTrustFromPEM(ldaptransport.Policy{Protection: cfg.LDAP.Protection, CAFile: cfg.LDAP.TLSCAFile, Revocation: cfg.LDAP.TLSRevocation}, caBody)
		if err != nil {
			return Snapshot{}, fmt.Errorf("prepare reload LDAP trust: %w", err)
		}
		cfg = cfg.WithLDAPTrust(trust)
		trustHash := trust.Fingerprint()
		hash.Write(trustHash[:])
		if topology != nil {
			body, err := json.Marshal(topology())
			if err != nil || len(body) > 1<<20 {
				return Snapshot{}, errors.New("invalid bounded topology snapshot")
			}
			hash.Write(body)
		}
		var identity [32]byte
		var restartIdentity [32]byte
		copy(identity[:], hash.Sum(nil))
		if len(restartInputs) != 0 {
			copy(restartIdentity[:], restartHash.Sum(nil))
		}
		return Snapshot{Config: cfg.Snapshot(), Fingerprint: identity, RestartFingerprint: restartIdentity}, ctx.Err()
	}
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
