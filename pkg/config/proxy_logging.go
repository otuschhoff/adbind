package config

import (
	"cmp"
	"errors"
	"net"
	"net/netip"
	"strconv"
)

func effectiveLogging(raw *LoggingConfig, domain string) (EffectiveLogging, error) {
	return effectiveProxyLogging(raw, domain, WindowsProxyProfile)
}

func validateEffectiveLoggingLimits(result EffectiveLogging) error {
	if result.MaxSizeMiB < 1 || result.MaxSizeMiB > 1024 || result.MaxRetainedFiles < 1 || result.MaxRetainedFiles > 1000 {
		return errors.New("logging limits exceed supported ranges")
	}
	if result.MaxQueueEvents < 1 || result.MaxQueueEvents > 65536 || result.MaxQueueBytes < 65536 || result.MaxQueueBytes > 64<<20 {
		return errors.New("logging limits exceed supported ranges")
	}
	return nil
}

func validateEffectiveSyslog(syslog SyslogConfig, result *EffectiveLogging, domain string) error {
	if result.SyslogTransport != "tcp" && result.SyslogTransport != "tls" {
		return errors.New("logging.syslog.transport must be tcp or tls")
	}
	if result.SyslogAddress == "" {
		port := "514"
		if result.SyslogTransport == "tls" {
			port = "6514"
		}
		result.SyslogAddress = net.JoinHostPort("syslog."+domain, port)
	}
	if addressErr := validateProxySyslogAddress(result.SyslogAddress); addressErr != nil {
		return addressErr
	}
	if (syslog.TLSCertificate == "") != (syslog.TLSPrivateKey == "") {
		return errors.New("logging.syslog requires both client certificate and private key")
	}
	if result.SyslogTransport != "tls" && (syslog.TLSCAFile != "" || syslog.TLSCertificate != "" || syslog.TLSPrivateKey != "") {
		return errors.New("logging.syslog TLS settings require transport: tls")
	}
	return nil
}

func effectiveProxyLogging(raw *LoggingConfig, domain, profile string) (EffectiveLogging, error) {
	cfg := LoggingConfig{}
	if raw != nil {
		cfg = *raw
	}
	syslog, file := cfg.Syslog, cfg.File
	result := EffectiveLogging{
		NativeLocalEnabled: profile == LinuxWinbindProfile,
		EventLogEnabled:    *cmp.Or(cfg.EventLog.Enabled, new(profile == WindowsProxyProfile)),
		SyslogEnabled:      *cmp.Or(syslog.Enabled, new(false)),
		SyslogTransport:    defaultString(syslog.Transport, "tcp"), SyslogAddress: syslog.Address,
		SyslogCAFile: syslog.TLSCAFile, SyslogCertFile: syslog.TLSCertificate, SyslogKeyFile: syslog.TLSPrivateKey,
		FileEnabled:      *cmp.Or(file.Enabled, new(false)),
		FilePath:         file.Path,
		MaxSizeMiB:       *cmp.Or(file.MaxSizeMiB, new(10)),
		MaxRetainedFiles: *cmp.Or(file.MaxRetainedFiles, new(7)),
		Compress:         *cmp.Or(file.Compress, new(true)),
		MaxQueueEvents:   *cmp.Or(cfg.MaxQueueEvents, new(1024)),
		MaxQueueBytes:    *cmp.Or(cfg.MaxQueueBytes, new(int64(4<<20))),
	}
	if err := validateEffectiveSyslog(syslog, &result, domain); err != nil {
		return result, err
	}
	if !result.NativeLocalEnabled && !result.EventLogEnabled && !result.FileEnabled {
		return result, errors.New("logging requires a local Event Log or file diagnostic channel")
	}
	if err := validateEffectiveLoggingLimits(result); err != nil {
		return result, err
	}
	return result, nil
}

func validateProxySyslogAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	number, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || number < 1 || number > 65535 {
		return errors.New("logging.syslog.address requires a host and port 1-65535")
	}
	ip, ipErr := netip.ParseAddr(host)
	if ipErr != nil {
		if _, domainErr := dnsDomain(host); domainErr != nil {
			return errors.New("logging.syslog.address has an invalid host")
		}
		return nil
	}
	if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.Unmap() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return errors.New("logging.syslog.address requires a unicast destination")
	}
	return nil
}
