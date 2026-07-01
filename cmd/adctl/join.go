package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/pkg/join"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const maxNetBIOSComputerNameLength = 15

func newJoinCmd() *cobra.Command {
	var opts join.Options

	cmd := &cobra.Command{
		Use:   "join",
		Short: "Join the local host to Active Directory",
		Long: `Join auto-discovers the AD DNS domain from the local host name,
creates or updates the corresponding computer account, writes a matching
machine keytab, writes a direct krb5.conf, and verifies TGT acquisition for
<SHORTNAME>$@<REALM>.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if provided := normalizeComputerName(opts.ComputerName); provided != "" {
				if len(provided) > maxNetBIOSComputerNameLength {
					return fmt.Errorf("computer name too long: %q exceeds %d characters", provided, maxNetBIOSComputerNameLength)
				}
				opts.ComputerName = provided
			}

			if err := maybePromptShortComputerName(cmd, &opts); err != nil {
				return err
			}

			if strings.TrimSpace(opts.AdminUser) == "" {
				user, err := promptLine("Admin user: ")
				if err != nil {
					return err
				}
				opts.AdminUser = user
			}
			if strings.TrimSpace(opts.AdminPassword) == "" {
				password, err := promptPassword("Admin password: ")
				if err != nil {
					return err
				}
				opts.AdminPassword = password
			}

			result, err := join.Run(context.Background(), opts)
			if err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Joined %s to %s (%s)\n", result.FQDN, result.Domain, result.NetBIOSName)
			fmt.Fprintf(cmd.OutOrStdout(), "Computer account: %s\n", result.ComputerPrincipal)
			fmt.Fprintf(cmd.OutOrStdout(), "Computer DN: %s\n", result.ComputerDN)
			fmt.Fprintf(cmd.OutOrStdout(), "LDAP server: %s\n", result.LDAPServer)
			fmt.Fprintf(cmd.OutOrStdout(), "KVNO: %d\n", result.KVNO)
			fmt.Fprintf(cmd.OutOrStdout(), "Keytab: %s\n", result.KeytabPath)
			fmt.Fprintf(cmd.OutOrStdout(), "krb5.conf: %s\n", result.Krb5ConfPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.Domain, "domain", "", "AD DNS domain to join; defaults to the local host domain")
	cmd.Flags().StringVar(&opts.AdminUser, "user", "", "AD admin user; prompts if omitted")
	cmd.Flags().StringVar(&opts.LDAPServer, "server", "", "Specific LDAP server or URL to use for the join")
	cmd.Flags().StringVar(&opts.TLSCAPath, "tls-ca", "", "PEM file with custom CA certificates for LDAP StartTLS/LDAPS verification")
	cmd.Flags().StringVar(&opts.ComputerOU, "ou", "", "Target OU/container DN for new computer objects (default CN=Computers)")
	cmd.Flags().StringVar(&opts.ComputerName, "computer-name", "", "Override the local computer short name")
	cmd.Flags().StringVar(&opts.KeytabPath, "keytab", "", "Destination keytab path (default /etc/krb5.keytab)")
	cmd.Flags().StringVar(&opts.Krb5ConfPath, "krb5-conf", "", "Destination krb5.conf path (default /etc/krb5.conf)")

	return cmd
}

func promptLine(prompt string) (string, error) {
	if _, err := fmt.Fprint(os.Stdout, prompt); err != nil {
		return "", err
	}
	reader := bufio.NewReader(os.Stdin)
	value, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("input cannot be empty")
	}
	return value, nil
}

func promptPassword(prompt string) (string, error) {
	if _, err := fmt.Fprint(os.Stdout, prompt); err != nil {
		return "", err
	}
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stdout)
	if err != nil {
		return "", err
	}
	password := strings.TrimSpace(string(value))
	if password == "" {
		return "", fmt.Errorf("password cannot be empty")
	}
	return password, nil
}

func maybePromptShortComputerName(cmd *cobra.Command, opts *join.Options) error {
	if strings.TrimSpace(opts.ComputerName) != "" {
		return nil
	}

	hostname, err := os.Hostname()
	if err != nil {
		return nil
	}

	autoName := normalizeComputerName(hostname)
	if len(autoName) <= maxNetBIOSComputerNameLength {
		return nil
	}

	fmt.Fprintf(cmd.ErrOrStderr(), "Hostname-derived computer name %q exceeds AD NetBIOS limit (%d).\n", autoName, maxNetBIOSComputerNameLength)
	for {
		value, err := promptLine(fmt.Sprintf("Computer name (max %d chars): ", maxNetBIOSComputerNameLength))
		if err != nil {
			return err
		}
		value = normalizeComputerName(value)
		if value == "" {
			fmt.Fprintln(cmd.ErrOrStderr(), "Computer name cannot be empty.")
			continue
		}
		if len(value) > maxNetBIOSComputerNameLength {
			fmt.Fprintf(cmd.ErrOrStderr(), "Computer name too long: %q exceeds %d characters.\n", value, maxNetBIOSComputerNameLength)
			continue
		}
		opts.ComputerName = value
		return nil
	}
}

func normalizeComputerName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if idx := strings.Index(name, "."); idx >= 0 {
		name = name[:idx]
	}
	return strings.ToLower(strings.TrimSpace(name))
}
