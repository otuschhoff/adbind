//go:build !windows

package adctl

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/join"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type joinCommandDependencies struct {
	hostname func() (string, error)
	terminal func(io.Reader) bool
	line     func(context.Context, io.Reader) (string, error)
	password func(context.Context, io.Reader) (string, error)
	run      func(context.Context, join.Options) (*join.Result, error)
}

func newJoinCmd(logger *logging.Logger) *cobra.Command {
	run := func(ctx context.Context, opts join.Options) (*join.Result, error) {
		return join.Run(ctx, logger, opts)
	}
	return newJoinCommand(joinCommandDependencies{os.Hostname, isJoinTerminal, readJoinInputLine, readJoinPassword, run})
}

func newJoinCommand(input joinCommandDependencies) *cobra.Command {
	var opts join.Options
	var computerNameShortRulesPath string
	var verbose bool

	cmd := &cobra.Command{
		Use:   "join",
		Args:  cobra.NoArgs,
		Short: "Join the local host to Active Directory",
		Long: `Join auto-discovers the AD DNS domain from the local host name,
creates or updates the corresponding computer account, writes a matching
machine keytab, writes a direct krb5.conf, and verifies TGT acquisition for
<SHORTNAME>$@<REALM>.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.Verbose = verbose
			if err := reportJoinVerbosity(cmd.ErrOrStderr(), verbose); err != nil {
				return err
			}

			ctx := cmdContext(cmd)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("prepare join: %w", err)
			}
			if err := resolveJoinComputerName(cmd, &opts, computerNameShortRulesPath, input); err != nil {
				return err
			}
			if err := promptJoinCredentials(cmd, &opts, input); err != nil {
				return err
			}

			result, err := input.run(ctx, opts)
			if err != nil {
				return err
			}
			if result == nil {
				return errors.New("join returned no verified result")
			}
			_, writeErr := fmt.Fprintf(cmd.OutOrStdout(), "Joined %s to %s (%s)\nComputer account: %s\nComputer DN: %s\nLDAP server: %s\nKVNO: %d\nKeytab: %s\nkrb5.conf: %s\nIdentity: %s\nSID: %s\nGUID: %s\n",
				result.FQDN, result.Domain, result.NetBIOSName, result.ComputerPrincipal, result.ComputerDN, result.LDAPServer,
				result.KVNO, result.KeytabPath, result.Krb5ConfPath, result.IdentityPath, result.ObjectSID, result.ObjectGUID)
			if writeErr != nil {
				return fmt.Errorf("write verified join result: %w", writeErr)
			}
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

func promptJoinValue(cmd *cobra.Command, input joinCommandDependencies, label string) (string, error) {
	if !input.terminal(cmd.InOrStdin()) {
		return "", errors.New("admin username input requires an interactive terminal; supply --user explicitly")
	}
	if _, err := fmt.Fprint(cmd.OutOrStdout(), label); err != nil {
		return "", fmt.Errorf("write join input prompt: %w", err)
	}
	value, err := input.line(cmdContext(cmd), cmd.InOrStdin())
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("input cannot be empty")
	}
	return value, nil
}

func promptAdminPassword(cmd *cobra.Command, input joinCommandDependencies, nonTTYMessage string) (string, error) {
	if !input.terminal(cmd.InOrStdin()) {
		return "", errors.New(nonTTYMessage)
	}
	if _, err := fmt.Fprint(cmd.OutOrStdout(), "Admin password: "); err != nil {
		return "", fmt.Errorf("write admin password prompt: %w", err)
	}
	password, err := input.password(cmdContext(cmd), cmd.InOrStdin())
	if _, newlineErr := fmt.Fprintln(cmd.OutOrStdout()); newlineErr != nil {
		return "", errors.Join(err, newlineErr)
	}
	if err != nil {
		return "", err
	}
	if password == "" {
		return "", errors.New("admin password cannot be empty")
	}
	return password, nil
}

func reportJoinVerbosity(output io.Writer, verbose bool) error {
	if !verbose {
		return nil
	}
	if _, err := fmt.Fprintln(output, "Verbose mode enabled."); err != nil {
		return fmt.Errorf("write verbose notice: %w", err)
	}
	return nil
}

func resolveJoinComputerName(cmd *cobra.Command, opts *join.Options, shortRulesPath string, input joinCommandDependencies) error {
	if cmd.Flags().Changed("computer-name") {
		name, err := join.ValidateComputerName(opts.ComputerName)
		if err != nil {
			return fmt.Errorf("validate computer-name override: %w", err)
		}
		opts.ComputerName = name
	}
	return maybePromptShortComputerName(cmd, opts, shortRulesPath, input)
}

func promptJoinCredentials(cmd *cobra.Command, opts *join.Options, input joinCommandDependencies) error {
	if strings.TrimSpace(opts.AdminUser) == "" {
		user, err := promptJoinValue(cmd, input, "Admin user: ")
		if err != nil {
			return err
		}
		opts.AdminUser = user
	}
	if opts.AdminPassword == "" {
		password, err := promptAdminPassword(cmd, input, "admin password input requires an interactive terminal; run join in an approved interactive session")
		if err != nil {
			return err
		}
		opts.AdminPassword = password
	}
	return nil
}

func maybePromptShortComputerName(cmd *cobra.Command, opts *join.Options, shortRulesPath string, input joinCommandDependencies) error {
	var rules []computerNameShortRule
	if shortRulesPath != "" {
		var err error
		rules, err = loadComputerNameShortRules(shortRulesPath)
		if err != nil {
			return err
		}
	}
	hostname, err := input.hostname()
	if err != nil {
		return fmt.Errorf("read local hostname before credentials: %w", err)
	}
	autoName, nameErr := join.HostComputerName(hostname)
	if nameErr != nil && !errors.Is(nameErr, join.ErrComputerNameTooLong) {
		return fmt.Errorf("derive local computer name: %w", nameErr)
	}
	if opts.ComputerName != "" {
		return nil
	}
	if nameErr == nil {
		opts.ComputerName = autoName
		return nil
	}
	autoName = strings.ToLower(strings.Split(strings.TrimSuffix(hostname, "."), ".")[0])

	if shortRulesPath != "" {
		candidate, ok := selectComputerNameShortRule(autoName, rules)
		if ok {
			opts.ComputerName = candidate
			return announceShortComputerName(cmd.ErrOrStderr(), candidate, shortRulesPath)
		}

		if _, writeErr := fmt.Fprintf(cmd.ErrOrStderr(), "No shortening rule in %q produced a valid computer name (<= %d chars).\n", shortRulesPath, join.MaxComputerNameLength); writeErr != nil {
			return fmt.Errorf("write shortening rule warning: %w", writeErr)
		}
	}

	if _, writeErr := fmt.Fprintf(cmd.ErrOrStderr(), "Hostname-derived computer name %q exceeds AD NetBIOS limit (%d).\n", autoName, join.MaxComputerNameLength); writeErr != nil {
		return fmt.Errorf("write computer name length warning: %w", writeErr)
	}
	if !input.terminal(cmd.InOrStdin()) {
		return errors.New("overlong host account requires an interactive terminal or --computer-name/valid --computer-name-short-rules; no credentials requested")
	}
	opts.ComputerName, err = promptShortComputerName(cmd, input)
	return err
}

func promptShortComputerName(cmd *cobra.Command, input joinCommandDependencies) (string, error) {
	ctx := cmdContext(cmd)
	for {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("prompt for computer name: %w", err)
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Computer name (max %d chars, without $): ", join.MaxComputerNameLength); err != nil {
			return "", fmt.Errorf("write computer name prompt: %w", err)
		}
		value, err := input.line(ctx, cmd.InOrStdin())
		if err != nil {
			return "", fmt.Errorf("computer name input: %w", err)
		}
		name, err := join.ValidateComputerName(value)
		if err != nil {
			if _, writeErr := fmt.Fprintln(cmd.ErrOrStderr(), err); writeErr != nil {
				return "", fmt.Errorf("write computer name validation error: %w", writeErr)
			}
			continue
		}
		return name, nil
	}
}

func announceShortComputerName(out io.Writer, candidate, path string) error {
	if _, err := fmt.Fprintf(out, "Using shortened computer name %q from rules file %q.\n", candidate, path); err != nil {
		return fmt.Errorf("write shortened computer name notice: %w", err)
	}
	return nil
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
	candidate, found := selectComputerNameShortRule(autoName, rules)
	return candidate, found, nil
}

func selectComputerNameShortRule(autoName string, rules []computerNameShortRule) (string, bool) {
	for _, rule := range rules {
		candidate, matched := applyComputerNameShortRule(autoName, rule)
		if !matched {
			continue
		}
		if name, err := join.ValidateComputerName(candidate); err == nil {
			return name, true
		}
	}
	return "", false
}

func loadComputerNameShortRules(path string) (_ []computerNameShortRule, err error) {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open computer-name-short-rules file %s: %w", path, err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close computer-name-short-rules directory: %w", closeErr))
		}
	}()
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open computer-name-short-rules file %s: %w", path, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close computer-name-short-rules file: %w", closeErr))
		}
	}()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat computer-name-short-rules file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("computer-name-short-rules must be a readable regular file: %s", path)
	}
	const maxRuleBytes = 64 << 10
	body, err := io.ReadAll(io.LimitReader(file, maxRuleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read computer-name-short-rules %s: %w", path, err)
	}
	if len(body) > maxRuleBytes {
		return nil, errors.New("computer-name-short-rules exceeds 64 KiB")
	}
	return parseComputerNameShortRules(path, body)
}

func parseComputerNameShortRules(path string, body []byte) ([]computerNameShortRule, error) {
	scanner := bufio.NewScanner(bytes.NewReader(body))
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
	return strings.ToLower(strings.TrimSpace(candidate)), true
}
