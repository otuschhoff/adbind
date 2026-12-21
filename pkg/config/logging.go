package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	maxLogFileSizeMiB       = 1024
	maxLogRetainedFiles     = 1000
	maxLogQueueEvents       = 65536
	maxLogQueueBytes        = 64 << 20
	defaultLogSizeMiB       = 10
	defaultLogRetainedFiles = 7
	defaultLogQueueEvents   = 1024
	defaultLogQueueBytes    = int64(4 << 20)
	maxSyslogCertChainLen   = 16
)

// NewLogger is an explicit library owner, not a runtime bootstrap.
func (settings EffectiveLogging) NewLogger(startup *logging.Logger, opts logging.Options) (*logging.Logger, error) {
	if err := settings.validateLoggerOptions(opts); err != nil {
		return nil, err
	}
	policy, err := settings.dispatcherOptions(opts.Structured)
	if err != nil {
		return nil, err
	}
	if settings.FileEnabled {
		opts.File = &logging.FileOptions{
			Path: settings.FilePath, MaxBytes: int64(settings.MaxSizeMiB) << 20,
			MaxRetainedFiles: settings.MaxRetainedFiles, Compress: &settings.Compress,
		}
		if settings.isNativeMirror(opts.MirrorFilePath) && opts.AutoSuffixFile {
			opts.File.FamilyPath = settings.FilePath
			opts.File.Path = logging.TimestampedPath(settings.FilePath, time.Now())
		}
		opts.MirrorFilePath = ""
	}
	if settings.EventLogEnabled && opts.EventLog == nil {
		opts.EventLog = &logging.EventLogOptions{}
	}
	if settings.SyslogEnabled {
		opts.Syslog, err = settings.syslogOptions(startup)
		if err != nil {
			return nil, fmt.Errorf("configure syslog: %w", err)
		}
	}
	opts.NativeLocal = settings.NativeLocalEnabled
	opts.Structured = &policy
	logger, err := logging.NewLoggerWithOptions(opts)
	if err != nil {
		return nil, fmt.Errorf("create configured logger: %w", err)
	}
	return logger, nil
}

func (settings EffectiveLogging) validateLoggerOptions(opts logging.Options) error {
	hasLocalSink := settings.NativeLocalEnabled || settings.FileEnabled || settings.EventLogEnabled
	if !hasLocalSink {
		return errors.New("configured logging requires a local bounded file or Event Log sink")
	}
	validFileSize := settings.MaxSizeMiB >= 1 && settings.MaxSizeMiB <= maxLogFileSizeMiB
	validRetention := settings.MaxRetainedFiles >= 1 && settings.MaxRetainedFiles <= maxLogRetainedFiles
	validQueueEvents := settings.MaxQueueEvents >= 1 && settings.MaxQueueEvents <= maxLogQueueEvents
	validQueueBytes := settings.MaxQueueBytes >= logging.MaxEventBytes && settings.MaxQueueBytes <= maxLogQueueBytes
	if !validFileSize || !validRetention || !validQueueEvents || !validQueueBytes {
		return errors.New("configured logging limits exceed supported ranges")
	}
	overridesMirror := opts.MirrorFilePath != "" && !settings.isNativeMirror(opts.MirrorFilePath)
	overridesEventLog := opts.EventLog != nil && !settings.EventLogEnabled
	if opts.File != nil || opts.Syslog != nil || overridesMirror || overridesEventLog {
		return errors.New("configured logger options must not override configured sink bounds")
	}
	return nil
}

func (settings EffectiveLogging) dispatcherOptions(source *logging.DispatcherOptions) (logging.DispatcherOptions, error) {
	policy := logging.DispatcherOptions{}
	if source != nil {
		policy = *source
		overridesEvents := policy.MaxQueueEvents != 0 && policy.MaxQueueEvents != settings.MaxQueueEvents
		overridesBytes := policy.MaxQueueBytes != 0 && policy.MaxQueueBytes != settings.MaxQueueBytes
		if overridesEvents || overridesBytes {
			return logging.DispatcherOptions{}, errors.New("configured logger options must not override configured queue bounds")
		}
	}
	policy.MaxQueueEvents, policy.MaxQueueBytes, policy.RequireLocal = settings.MaxQueueEvents, settings.MaxQueueBytes, true
	return policy, nil
}

func (settings EffectiveLogging) isNativeMirror(path string) bool {
	return settings.NativeLocalEnabled && settings.FileEnabled && path == settings.FilePath
}

func (settings EffectiveLogging) syslogOptions(startup *logging.Logger) (*logging.SyslogOptions, error) {
	host, err := logging.ValidateSyslogAddress(settings.SyslogAddress)
	if err != nil {
		return nil, fmt.Errorf("validate syslog destination: %w", err)
	}
	if settings.SyslogTransport != transportTCP && settings.SyslogTransport != protectionModeTLS {
		return nil, errors.New("syslog transport must be tcp or tls")
	}
	opts := &logging.SyslogOptions{Address: settings.SyslogAddress, Transport: settings.SyslogTransport}
	if settings.SyslogTransport == transportTCP {
		if settings.SyslogCAFile != "" || settings.SyslogCertFile != "" || settings.SyslogKeyFile != "" {
			return nil, errors.New("plaintext syslog must not contain TLS configuration")
		}
		return opts, nil
	}
	trust, err := ldaptransport.NewTrust(startup, ldaptransport.Policy{Protection: protectionModeTLS, CAFile: settings.SyslogCAFile})
	if err != nil {
		return nil, fmt.Errorf("configure syslog TLS trust: %w", err)
	}
	opts.TLS, err = trust.TLSConfig(host)
	if err != nil {
		return nil, fmt.Errorf("configure syslog TLS: %w", err)
	}
	if (settings.SyslogCertFile == "") != (settings.SyslogKeyFile == "") {
		return nil, errors.New("syslog client TLS requires both certificate and private key")
	}
	if settings.SyslogCertFile != "" {
		certificate, err := syslogClientCertificate(settings.SyslogCertFile, settings.SyslogKeyFile)
		if err != nil {
			return nil, err
		}
		opts.TLS.Certificates = []tls.Certificate{certificate}
	}
	return opts, nil
}

func syslogClientCertificate(publicPath, privatePath string) (tls.Certificate, error) {
	public, err := netutil.ReadRegularFile(publicPath, maxConfigFileBytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read syslog client certificate: %w", err)
	}
	private, err := netutil.ReadPrivateFile(privatePath, maxConfigFileBytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read syslog client private key: %w", err)
	}
	defer clear(private)
	certificate, err := tls.X509KeyPair(public, private)
	if err != nil || len(certificate.Certificate) == 0 || len(certificate.Certificate) > maxSyslogCertChainLen {
		return tls.Certificate{}, errors.New("syslog client certificate/key pair is invalid")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	now := time.Now()
	if err != nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, errors.New("syslog client certificate is invalid, expired or not yet valid")
	}
	clientAuth := len(leaf.ExtKeyUsage) == 0
	for _, usage := range leaf.ExtKeyUsage {
		clientAuth = clientAuth || usage == x509.ExtKeyUsageClientAuth || usage == x509.ExtKeyUsageAny
	}
	if !clientAuth {
		return tls.Certificate{}, errors.New("syslog client certificate requires clientAuth EKU")
	}
	certificate.Leaf = leaf
	return certificate, nil
}
