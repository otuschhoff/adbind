//go:build !windows

package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/join"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const maxNetBIOSComputerNameLength = 15

func newJoinCmd() *cobra.Command {
	var opts join.Options
	var computerNameShortRulesPath string
	var verbose bool

	cmd := &cobra.Command{
		Use:   "join",
		Short: "Join the local host to Active Directory",
		Long: `Join auto-discovers the AD DNS domain from the local host name,
creates or updates the corresponding computer account, writes a matching
machine keytab, writes a direct krb5.conf, and verifies TGT acquisition for
<SHORTNAME>$@<REALM>.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Verbose = verbose
			if verbose {
				dcrouter.SetDCRouterDebug(true)
				fmt.Fprintln(cmd.ErrOrStderr(), "Verbose mode enabled.")
			}

			if provided := normalizeComputerName(opts.ComputerName); provided != "" {
				if len(provided) > maxNetBIOSComputerNameLength {
					return fmt.Errorf("computer name too long: %q exceeds %d characters", provided, maxNetBIOSComputerNameLength)
				}
				opts.ComputerName = provided
			}

			if err := maybePromptShortComputerName(cmd, &opts, computerNameShortRulesPath); err != nil {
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
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose join diagnostics")
	cmd.Flags().StringVar(&opts.ComputerOU, "ou", "", "Target OU/container DN for new computer objects (default CN=Computers)")
	cmd.Flags().StringVar(&opts.ComputerName, "computer-name", "", "Override the local computer short name")
	cmd.Flags().StringVar(&computerNameShortRulesPath, "computer-name-short-rules", "", "Plain-text rule file (match:replacement per line) used to shorten overlong auto-derived computer names")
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

func maybePromptShortComputerName(cmd *cobra.Command, opts *join.Options, shortRulesPath string) error {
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

	if strings.TrimSpace(shortRulesPath) != "" {
		candidate, ok, err := deriveComputerNameFromShortRules(autoName, shortRulesPath)
		if err != nil {
			return err
		}
		if ok {
			opts.ComputerName = candidate
			fmt.Fprintf(cmd.ErrOrStderr(), "Using shortened computer name %q from rules file %q.\n", candidate, shortRulesPath)
			return nil
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "No shortening rule in %q produced a valid computer name (<= %d chars).\n", shortRulesPath, maxNetBIOSComputerNameLength)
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

type computerNameShortRule struct {
	match       string
	replacement string
}

func deriveComputerNameFromShortRules(autoName string, rulesPath string) (string, bool, error) {
	rules, err := loadComputerNameShortRules(rulesPath)
	if err != nil {
		return "", false, err
	}
	for _, rule := range rules {
		candidate, matched := applyComputerNameShortRule(autoName, rule)
		if !matched {
			continue
		}
		if candidate != "" && len(candidate) <= maxNetBIOSComputerNameLength {
			return candidate, true, nil
		}
	}
	return "", false, nil
}

func loadComputerNameShortRules(path string) ([]computerNameShortRule, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open computer-name-short-rules file %s: %w", path, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	rules := make([]computerNameShortRule, 0)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sep := strings.Index(line, ":")
		if sep <= 0 || sep >= len(line)-1 {
			return nil, fmt.Errorf("invalid rule in %s at line %d: expected match:replacement", path, lineNum)
		}
		match := strings.TrimSpace(line[:sep])
		replacement := strings.TrimSpace(line[sep+1:])
		if match == "" {
			return nil, fmt.Errorf("invalid rule in %s at line %d: match cannot be empty", path, lineNum)
		}
		rules = append(rules, computerNameShortRule{match: match, replacement: replacement})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read computer-name-short-rules file %s: %w", path, err)
	}
	return rules, nil
}

func applyComputerNameShortRule(name string, rule computerNameShortRule) (string, bool) {
	if !strings.Contains(name, rule.match) {
		return "", false
	}
	candidate := strings.Replace(name, rule.match, rule.replacement, 1)
	return normalizeComputerName(candidate), true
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
