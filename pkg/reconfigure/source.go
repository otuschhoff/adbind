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

func FileSource(path string, override func(*config.Config), topology func() any) Source {
	return func(ctx context.Context) (Snapshot, error) {
		if err := ctx.Err(); err != nil {
			return Snapshot{}, err
		}
		cfg, err := config.LoadConfigPlan(path)
		if err != nil {
			return Snapshot{}, err
		}
		if override != nil {
			override(cfg)
		}
		if err := cfg.RequireCredentialBackend(); err != nil {
			return Snapshot{}, err
		}
		hash := sha256.New()
		restartHash := sha256.New()
		restartInputs := make(map[string]bool)
		body, err := json.Marshal(cfg)
		if err != nil {
			return Snapshot{}, err
		}
		hash.Write(body)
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
		if cfg.Profile() == config.WindowsProxyProfile {
			settings, err := cfg.EffectiveWindowsSettings()
			if err != nil {
				return Snapshot{}, err
			}
			if settings.KeytabPath == "" {
				return Snapshot{}, errors.New("Windows reload requires a provisioned keytab path")
			}
			if settings.LDAP.Enabled && settings.LDAP.TLSCertificate != "" {
				paths = append(paths, settings.LDAP.TLSCertificate, settings.LDAP.TLSPrivateKey)
				restartInputs[settings.LDAP.TLSCertificate], restartInputs[settings.LDAP.TLSPrivateKey] = true, true
			}
			if settings.Logging.SyslogEnabled && settings.Logging.SyslogTransport == "tls" {
				for _, path := range []string{settings.Logging.SyslogCAFile, settings.Logging.SyslogCertFile, settings.Logging.SyslogKeyFile} {
					if path != "" {
						paths = append(paths, path)
						restartInputs[path] = true
					}
				}
			}
		}
		seenPaths := make(map[string]bool)
		var caBody []byte
		for _, filePath := range paths {
			if seenPaths[filePath] {
				continue
			}
			seenPaths[filePath] = true
			if err := ctx.Err(); err != nil {
				return Snapshot{}, err
			}
			body, err := netutil.ReadRegularFile(filePath, 1<<20)
			if err != nil {
				return Snapshot{}, fmt.Errorf("reload input unavailable: %w", err)
			}
			fileHash := sha256.Sum256(body)
			hash.Write(fileHash[:])
			if restartInputs[filePath] {
				restartHash.Write(fileHash[:])
			}
			if filePath == cfg.LDAP.TLSCAFile {
				caBody = append([]byte(nil), body...)
			}
			if cfg.Profile() == config.WindowsProxyProfile && filePath == cfg.Kerberos.Keytab {
				kt := keytab.New()
				parseErr := kt.Unmarshal(body)
				metadata := keytabutil.Metadata(kt)
				for _, entry := range kt.Entries {
					for index := range entry.Key.KeyValue {
						entry.Key.KeyValue[index] = 0
					}
				}
				for index := range body {
					body[index] = 0
				}
				if parseErr != nil {
					return Snapshot{}, errors.New("Windows reload keytab has invalid format")
				}
				hostname, err := os.Hostname()
				if err != nil {
					return Snapshot{}, fmt.Errorf("cannot determine machine principal hostname: %w", err)
				}
				resolved, selection, err := cfg.ResolveWindowsPrincipal(hostname, metadata)
				if err != nil {
					return Snapshot{}, err
				}
				cfg = resolved
				identity, err := json.Marshal(selection)
				if err != nil {
					return Snapshot{}, err
				}
				hash.Write(identity)
			}
			for index := range body {
				body[index] = 0
			}
		}
		trust, err := ldaptransport.NewTrustFromPEM(ldaptransport.Policy{Protection: cfg.LDAP.Protection, CAFile: cfg.LDAP.TLSCAFile, Revocation: cfg.LDAP.TLSRevocation}, caBody)
		if err != nil {
			return Snapshot{}, err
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
