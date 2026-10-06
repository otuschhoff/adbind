package reconfigure

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func FileSource(path string, override func(*config.Config), topology func() any) Source {
	return func(ctx context.Context) (Snapshot, error) {
		if err := ctx.Err(); err != nil {
			return Snapshot{}, err
		}
		cfg, err := config.LoadConfig(path)
		if err != nil {
			return Snapshot{}, err
		}
		if override != nil {
			override(cfg)
		}
		hash := sha256.New()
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
		if cfg.LDAP.UseTLS {
			ca := cfg.LDAP.TLSCAFile
			if ca == "" {
				ca = "/etc/ssl/certs/ca-certificates.crt"
				if _, err := os.Stat(ca); errors.Is(err, os.ErrNotExist) {
					ca = ""
				}
			}
			if ca != "" {
				paths = append(paths, ca)
			}
		}
		for _, filePath := range paths {
			if err := ctx.Err(); err != nil {
				return Snapshot{}, err
			}
			body, err := netutil.ReadRegularFile(filePath, 1<<20)
			if err != nil {
				return Snapshot{}, fmt.Errorf("reload input unavailable: %w", err)
			}
			fileHash := sha256.Sum256(body)
			hash.Write(fileHash[:])
			for index := range body {
				body[index] = 0
			}
		}
		if topology != nil {
			body, err := json.Marshal(topology())
			if err != nil || len(body) > 1<<20 {
				return Snapshot{}, errors.New("invalid bounded topology snapshot")
			}
			hash.Write(body)
		}
		var identity [32]byte
		copy(identity[:], hash.Sum(nil))
		return Snapshot{Config: cfg.Snapshot(), Fingerprint: identity}, ctx.Err()
	}
}
