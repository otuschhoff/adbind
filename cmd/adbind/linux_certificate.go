//go:build !windows

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapcert"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func manageLinuxLDAPCertificate(cmd *cobra.Command, path, state string, renew bool) (err error) {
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
	path, err = filepath.Abs(path)
	if err != nil {
		return err
	}
	body, err := netutil.ReadControlledFile(path, 1<<20)
	if err != nil {
		return err
	}
	cfg, err := config.ParseOfflineConfigPlan(body)
	clear(body)
	if err != nil {
		return err
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		return err
	}
	if !settings.Proxy.LDAP.Enabled {
		return errors.New("LDAP certificate management requires an enabled Linux LDAP listener")
	}
	if !renew {
		target := settings.Proxy.LDAP.TLSCertificate
		if target == "" {
			target = filepath.Join(state, "ldap", "ldap-server.pem")
		}
		if _, err := os.Lstat(target); err != nil {
			return fmt.Errorf("LDAP certificate does not exist; start the instance or explicitly renew its generated identity: %w", err)
		}
	}
	lock, err := lockLinuxInstance(state)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	opts := ldapcert.Options{
		Directory:       filepath.Join(state, "ldap"),
		CertificateFile: settings.Proxy.LDAP.TLSCertificate, KeyFile: settings.Proxy.LDAP.TLSPrivateKey, Renew: renew,
	}
	address, err := netip.ParseAddr(settings.Proxy.LDAP.Address)
	if err != nil {
		return err
	}
	if address.IsLoopback() {
		opts.LoopbackAddresses = []netip.Addr{address}
	}
	if opts.CertificateFile != "" {
		if err := netutil.ValidateOwnedParents(opts.KeyFile); err != nil {
			return err
		}
		public, err := netutil.ReadTrustedFile(opts.CertificateFile, 1<<20)
		if err != nil {
			return err
		}
		defer clear(public)
		private, err := netutil.ReadPrivateFile(opts.KeyFile, 1<<20)
		if err != nil {
			return err
		}
		defer clear(private)
		if err := ldapcert.ValidatePEM(public, private, opts); err != nil {
			return err
		}
	}
	material, err := ldapcert.Provision(opts)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "LDAP certificate SHA256=%s expires=%s renewal_due=%t; client trust/pins require explicit approval\n",
		material.Fingerprint, material.Expires.UTC().Format("2006-01-02T15:04:05Z"), material.RenewalDue); err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(material.PublicPEM)
	return err
}
