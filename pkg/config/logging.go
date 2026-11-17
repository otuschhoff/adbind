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

// NewLogger is an explicit library owner, not a runtime bootstrap.
func (settings EffectiveLogging) NewLogger(opts logging.Options) (*logging.Logger, error) {
	if !settings.NativeLocalEnabled && !settings.FileEnabled && !settings.EventLogEnabled {
		return nil, errors.New("configured logging requires a local bounded file or Event Log sink")
	}
	if settings.MaxSizeMiB < 1 || settings.MaxSizeMiB > 1024 || settings.MaxRetainedFiles < 1 || settings.MaxRetainedFiles > 1000 ||
		settings.MaxQueueEvents < 1 || settings.MaxQueueEvents > 65536 || settings.MaxQueueBytes < logging.MaxEventBytes || settings.MaxQueueBytes > 64<<20 {
		return nil, errors.New("configured logging limits exceed supported ranges")
	}
	nativeMirror := settings.NativeLocalEnabled && settings.FileEnabled && opts.MirrorFilePath == settings.FilePath
	if opts.File != nil || opts.MirrorFilePath != "" && !nativeMirror || opts.Syslog != nil || opts.EventLog != nil && !settings.EventLogEnabled {
		return nil, errors.New("configured logger options must not override configured sink bounds")
	}
	policy := logging.DispatcherOptions{}
	if opts.Structured != nil {
		policy = *opts.Structured
		if policy.MaxQueueEvents != 0 && policy.MaxQueueEvents != settings.MaxQueueEvents ||
			policy.MaxQueueBytes != 0 && policy.MaxQueueBytes != settings.MaxQueueBytes {
			return nil, errors.New("configured logger options must not override configured queue bounds")
		}
	}
	if settings.FileEnabled {
		opts.File = &logging.FileOptions{Path: settings.FilePath, MaxBytes: int64(settings.MaxSizeMiB) << 20,
			MaxRetainedFiles: settings.MaxRetainedFiles, Compress: &settings.Compress}
		if nativeMirror && opts.AutoSuffixFile {
			opts.File.FamilyPath = settings.FilePath
			opts.File.Path = logging.TimestampedPath(settings.FilePath, time.Now())
		}
		opts.MirrorFilePath = ""
	}
	if settings.EventLogEnabled && opts.EventLog == nil {
		opts.EventLog = &logging.EventLogOptions{}
	}
	if settings.SyslogEnabled {
		var err error
		opts.Syslog, err = settings.syslogOptions()
		if err != nil {
			return nil, fmt.Errorf("configure syslog: %w", err)
		}
	}
	policy.MaxQueueEvents, policy.MaxQueueBytes, policy.RequireLocal = settings.MaxQueueEvents, settings.MaxQueueBytes, true
	opts.NativeLocal = settings.NativeLocalEnabled
	opts.Structured = &policy
	logger, err := logging.NewLoggerWithOptions(opts)
	if err != nil {
		return nil, fmt.Errorf("create configured logger: %w", err)
	}
	return logger, nil
}

func (settings EffectiveLogging) syslogOptions() (*logging.SyslogOptions, error) {
	host, err := logging.ValidateSyslogAddress(settings.SyslogAddress)
	if err != nil {
		return nil, fmt.Errorf("validate syslog destination: %w", err)
	}
	if settings.SyslogTransport != "tcp" && settings.SyslogTransport != "tls" {
		return nil, errors.New("syslog transport must be tcp or tls")
	}
	opts := &logging.SyslogOptions{Address: settings.SyslogAddress, Transport: settings.SyslogTransport}
	if settings.SyslogTransport == "tcp" {
		if settings.SyslogCAFile != "" || settings.SyslogCertFile != "" || settings.SyslogKeyFile != "" {
			return nil, errors.New("plaintext syslog must not contain TLS configuration")
		}
		return opts, nil
	}
	trust, err := ldaptransport.NewTrust(ldaptransport.Policy{Protection: "tls", CAFile: settings.SyslogCAFile})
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
	public, err := netutil.ReadRegularFile(publicPath, 1<<20)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read syslog client certificate: %w", err)
	}
	private, err := netutil.ReadPrivateFile(privatePath, 1<<20)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read syslog client private key: %w", err)
	}
	defer clear(private)
	certificate, err := tls.X509KeyPair(public, private)
	if err != nil || len(certificate.Certificate) == 0 || len(certificate.Certificate) > 16 {
		return tls.Certificate{}, errors.New("syslog client certificate/key pair is invalid")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || leaf.IsCA || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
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
