package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

// ForegroundSource requires private local inputs before each bounded fingerprint
// pass. An installed service instead uses its immutable ownership manifest.
func ForegroundSource(appLogger *logging.Logger, path string, override func(*config.Config)) reconfigure.Source {
	source := reconfigure.FileSource(appLogger, path, override, nil)
	return func(ctx context.Context) (_ reconfigure.Snapshot, err error) {
		if contextErr := ctx.Err(); contextErr != nil {
			return reconfigure.Snapshot{}, fmt.Errorf("load Windows service configuration snapshot: %w", contextErr)
		}
		file, err := windowsplatform.OpenPrivateFile(path, false)
		if err != nil {
			return reconfigure.Snapshot{}, fmt.Errorf("foreground config requires private local access: %w", err)
		}
		defer func() { err = errors.Join(err, file.Close()) }()
		inputs, err := foregroundInputs(appLogger, path, override)
		if err != nil {
			return reconfigure.Snapshot{}, err
		}
		seen := map[string]bool{path: true}
		for _, path := range inputs {
			if path == "" || seen[path] {
				continue
			}
			seen[path] = true
			input, err := windowsplatform.OpenPrivateFile(path, false)
			if err != nil {
				return reconfigure.Snapshot{}, fmt.Errorf("foreground trust/credential input requires private local access: %w", err)
			}
			defer func() { err = errors.Join(err, input.Close()) }()
		}
		return source(ctx)
	}
}

func foregroundInputs(appLogger *logging.Logger, path string, override func(*config.Config)) ([]string, error) {
	cfg, err := config.LoadConfigPlan(appLogger, path)
	if err != nil {
		return nil, fmt.Errorf("load foreground config plan: %w", err)
	}
	if override != nil {
		override(cfg)
	}
	if backendErr := cfg.RequireCredentialBackend(); backendErr != nil {
		return nil, fmt.Errorf("check foreground credential backend availability: %w", backendErr)
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return nil, fmt.Errorf("resolve foreground Windows settings: %w", err)
	}
	return []string{
		settings.KeytabPath, cfg.LDAP.TLSCAFile,
		settings.LDAP.TLSCertificate, settings.LDAP.TLSPrivateKey,
		settings.Logging.SyslogCAFile, settings.Logging.SyslogCertFile, settings.Logging.SyslogKeyFile,
	}, nil
}

// RunProxyForeground runs the same proxy/logging/lifecycle owners as SCM. Only
// this non-manifest configuration source is watched for validated reloads.
func RunProxyForeground(ctx context.Context, sourceFor func(*logging.Logger) reconfigure.Source, opts InstalledOptions) error {
	if sourceFor == nil || opts.ServiceSID != "" || opts.Generation != 0 {
		return errors.New("foreground proxy requires its own source, without a managed SID/generation")
	}
	source := sourceFor(opts.StartupLogger)
	if source == nil {
		return errors.New("foreground proxy requires a startup source")
	}
	risk := opts
	snapshot, err := checkForegroundSource(source, risk)(ctx)
	if err != nil {
		return err
	}

	if snapshot.Config == nil {
		return errors.New("foreground source returned no configuration")
	}
	if err := snapshot.Config.RequireSupportedRuntime(); err != nil {
		return fmt.Errorf("check foreground proxy runtime support: %w", err)
	}
	if err := snapshot.Config.Validate(); err != nil {
		return fmt.Errorf("validate foreground proxy configuration: %w", err)
	}
	opts.Generation = 1
	return RunForeground(ctx, Options{
		Name: opts.Name, StateDirectory: opts.StateDirectory, Logger: opts.StartupLogger,
		StartTimeout: 30 * time.Second, ShutdownTimeout: snapshot.Config.ServiceLimits.WithDefaults().ShutdownTimeout,
	},
		func(ctx context.Context) (Engine, error) {
			engine, err := prepareProxy(ctx, snapshot.Config, opts, func(logger *logging.Logger) reconfigure.Source {
				reload := sourceFor(logger)
				if reload == nil {
					return nil
				}
				return checkForegroundSource(reload, risk)
			})
			if err != nil {
				return nil, err
			}
			return engine, nil
		})
}

func checkForegroundSource(input reconfigure.Source, opts InstalledOptions) reconfigure.Source {
	return func(ctx context.Context) (reconfigure.Snapshot, error) {
		snapshot, err := input(ctx)
		if err != nil {
			return reconfigure.Snapshot{}, err
		}
		if snapshot.Config == nil {
			return reconfigure.Snapshot{}, errors.New("foreground source returned no configuration")
		}
		settings, err := snapshot.Config.EffectiveWindowsSettings()
		if err != nil {
			return reconfigure.Snapshot{}, fmt.Errorf("resolve foreground proxy settings: %w", err)
		}
		if err := settings.CheckRiskAcknowledgments(opts.AcknowledgeAuthRaceRisk, opts.AcknowledgePasswordCacheRisk); err != nil {
			return reconfigure.Snapshot{}, fmt.Errorf("check foreground proxy risk acknowledgments: %w", err)
		}
		return snapshot, nil
	}
}
