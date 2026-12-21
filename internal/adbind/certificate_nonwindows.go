//go:build !windows

package adbind

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapcert"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func manageLinuxLDAPCertificate(appLogger *logging.Logger, cmd *cobra.Command, path, state string, renew bool) (err error) {
	var incompatible string
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		switch flag.Name {
		case "config", "state-directory", "print-ldap-certificate", "renew-ldap-certificate":
		default:
			if incompatible == "" {
				incompatible = flag.Name
			}
		}
	})
	if incompatible != "" {
		return fmt.Errorf("--%s cannot be combined with offline LDAP certificate management", incompatible)
	}
	settings, err := loadCertificateListenerSettings(appLogger, path)
	if err != nil {
		return err
	}
	if !renew {
		if checkErr := checkExistingLDAPCertificate(state, settings.Proxy.LDAP.TLSCertificate); checkErr != nil {
			return checkErr
		}
	}
	lock, err := lockLinuxInstance(state)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	return publishLDAPCertificate(cmd, state, settings, renew)
}

func loadCertificateListenerSettings(appLogger *logging.Logger, path string) (*config.LinuxSettings, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve certificate configuration path: %w", err)
	}
	body, err := netutil.ReadControlledFile(path, maxConfigReadBytes)
	if err != nil {
		return nil, fmt.Errorf("read certificate configuration: %w", err)
	}
	defer clear(body)
	cfg, err := config.ParseOfflineConfigPlan(appLogger, body)
	if err != nil {
		return nil, fmt.Errorf("parse certificate configuration: %w", err)
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		return nil, fmt.Errorf("resolve certificate listener settings: %w", err)
	}
	if !settings.Proxy.LDAP.Enabled {
		return nil, errors.New("LDAP certificate management requires an enabled Linux LDAP listener")
	}
	return &settings, nil
}

func checkExistingLDAPCertificate(state, target string) error {
	if target == "" {
		target = filepath.Join(state, "ldap", "ldap-server.pem")
	}
	if _, err := os.Lstat(target); err != nil {
		return fmt.Errorf("LDAP certificate does not exist; start the instance or explicitly renew its generated identity: %w", err)
	}
	return nil
}

func publishLDAPCertificate(cmd *cobra.Command, state string, settings *config.LinuxSettings, renew bool) error {
	opts := ldapcert.Options{
		Directory:       filepath.Join(state, "ldap"),
		CertificateFile: settings.Proxy.LDAP.TLSCertificate, KeyFile: settings.Proxy.LDAP.TLSPrivateKey, Renew: renew,
	}
	address, err := netip.ParseAddr(settings.Proxy.LDAP.Address)
	if err != nil {
		return fmt.Errorf("parse LDAP certificate listener address: %w", err)
	}
	if address.IsLoopback() {
		opts.LoopbackAddresses = []netip.Addr{address}
	}
	if opts.CertificateFile != "" {
		if validationErr := validateSuppliedLDAPCertificate(opts); validationErr != nil {
			return validationErr
		}
	}

	material, err := ldapcert.Provision(opts)
	if err != nil {
		return fmt.Errorf("provision LDAP certificate: %w", err)
	}
	if _, fprintfErr := fmt.Fprintf(cmd.ErrOrStderr(), "LDAP certificate SHA256=%s expires=%s renewal_due=%t; client trust/pins require explicit approval\n",
		material.Fingerprint, material.Expires.UTC().Format(time.RFC3339), material.RenewalDue); fprintfErr != nil {
		return fmt.Errorf("write LDAP certificate summary: %w", fprintfErr)
	}
	if _, writeErr := bytes.NewReader(material.PublicPEM).WriteTo(cmd.OutOrStdout()); writeErr != nil {
		return fmt.Errorf("write LDAP public certificate: %w", writeErr)
	}
	return nil
}

func validateSuppliedLDAPCertificate(opts ldapcert.Options) error {
	if err := netutil.ValidateOwnedParents(opts.KeyFile); err != nil {
		return fmt.Errorf("validate LDAP private key directory ownership: %w", err)
	}
	public, err := netutil.ReadTrustedFile(opts.CertificateFile, maxConfigReadBytes)
	if err != nil {
		return fmt.Errorf("read LDAP certificate: %w", err)
	}
	defer clear(public)
	private, err := netutil.ReadPrivateFile(opts.KeyFile, maxConfigReadBytes)
	if err != nil {
		return fmt.Errorf("read LDAP private key: %w", err)
	}
	defer clear(private)
	if err := ldapcert.ValidatePEM(public, private, opts); err != nil {
		return fmt.Errorf("validate existing LDAP certificate and key: %w", err)
	}
	return nil
}
