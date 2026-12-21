package adctl

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pki"
)

func newPKIOCSPACmd(cfg *pkiConfig) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ocspa",
		Short: "MS-OCSPA DCOM Online Responder administration methods (IOCSPAdminD)",
	}

	cmd.AddCommand(
		newPKIOCSPAPingCmd(cfg),
		newPKIOCSPARolesCmd(cfg),
		newPKIOCSPAPropCmd(cfg),
		newPKIOCSPAHashAlgsCmd(cfg),
		newPKIOCSPAProbeCmd(cfg),
	)
	return cmd
}

func openPKIOCSPASession(ctx context.Context, cfg *pkiConfig) (*pki.OCSPASession, error) {
	if strings.TrimSpace(cfg.host) == "" {
		return nil, errors.New("--host is required for ocspa commands (target Online Responder hostname)")
	}
	opts, err := cfg.buildPKIOptions(ctx, false)
	if err != nil {
		return nil, err
	}
	sess, err := pki.OpenOCSPA(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("open OCSPA session: %w", err)
	}
	return sess, nil
}

func newPKIOCSPAPingCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "ping",
		Short: "Call IOCSPAdminD::Ping on the Online Responder",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmdContext(cmd)
			sess, err := openPKIOCSPASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer closePKISession(ctx, sess.Close)

			if err := sess.Ping(ctx); err != nil {
				return fmt.Errorf("OCSPA ping: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "IOCSPAdminD::Ping OK (%s)\n", sess.Host())
			return nil
		},
	}
}

func newPKIOCSPARolesCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "roles",
		Short: "Query caller's Online Responder roles (IOCSPAdminD::GetMyRoles)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmdContext(cmd)
			sess, err := openPKIOCSPASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer closePKISession(ctx, sess.Close)

			roles, err := sess.GetMyRoles(ctx)
			if err != nil {
				return fmt.Errorf("OCSPA roles: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Target: %s\nRoles:  0x%08x (%s)\n",
				sess.Host(), uint32(roles), pki.FormatCARoles(roles)) //nolint:gosec // Role bitmask displayed as 32-bit hex.
			return nil
		},
	}
}

func newPKIOCSPAPropCmd(cfg *pkiConfig) *cobra.Command {
	var name string

	cmd := &cobra.Command{
		Use:   "prop",
		Short: "Query an Online Responder property (IOCSPAdminD::GetOCSPProperty)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requirePKIFlag(name, "--name"); err != nil {
				return err
			}
			ctx := cmdContext(cmd)
			sess, err := openPKIOCSPASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer closePKISession(ctx, sess.Close)

			val, err := sess.GetProperty(ctx, name)
			if err != nil {
				return fmt.Errorf("OCSPA prop: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", name, val)
			return nil
		},
	}

	cmd.Flags().StringVar(&name, "name", "CAEntries", "Property name (e.g. CAEntries, ArrayController, ArrayMembers, AuditFilter)")
	return cmd
}

func newPKIOCSPAHashAlgsCmd(cfg *pkiConfig) *cobra.Command {
	var caConfig string

	cmd := &cobra.Command{
		Use:   "hash-algs",
		Short: "List supported hash algorithms for a revocation config (IOCSPAdminD::GetHashAlgorithms)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requirePKIFlag(caConfig, "--config"); err != nil {
				return err
			}
			ctx := cmdContext(cmd)
			sess, err := openPKIOCSPASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer closePKISession(ctx, sess.Close)

			val, err := sess.GetHashAlgorithms(ctx, caConfig)
			if err != nil {
				return fmt.Errorf("OCSPA hash-algs: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "HashAlgorithms(%s): %s\n", caConfig, val)
			return nil
		},
	}

	cmd.Flags().StringVar(&caConfig, "config", "", "Revocation configuration ID (required)")
	return cmd
}

func newPKIOCSPAProbeCmd(cfg *pkiConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "probe",
		Short: "Run read-only MS-OCSPA probe (Ping, GetMyRoles, GetOCSPProperty)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmdContext(cmd)
			out := cmd.OutOrStdout()
			sess, err := openPKIOCSPASession(ctx, cfg)
			if err != nil {
				return err
			}
			defer closePKISession(ctx, sess.Close)

			if err := sess.Ping(ctx); err != nil {
				return fmt.Errorf("OCSPA probe ping: %w", err)
			}
			_, _ = fmt.Fprintf(out, "[OK] IOCSPAdminD::Ping (%s)\n", sess.Host())

			if roles, err := sess.GetMyRoles(ctx); err != nil {
				_, _ = fmt.Fprintf(out, "[WARN] IOCSPAdminD::GetMyRoles: %v\n", err)
			} else {
				_, _ = fmt.Fprintf(out, "[OK] IOCSPAdminD::GetMyRoles: 0x%08x (%s)\n", uint32(roles), pki.FormatCARoles(roles)) //nolint:gosec // Role bitmask displayed as 32-bit hex.
			}

			for _, prop := range [...]string{"ArrayController", "CAEntries"} {
				val, err := sess.GetProperty(ctx, prop)
				if err != nil {
					_, _ = fmt.Fprintf(out, "[WARN] GetOCSPProperty(%s): %v\n", prop, err)
					continue
				}
				_, _ = fmt.Fprintf(out, "[OK] GetOCSPProperty(%s): %s\n", prop, val)
			}
			return nil
		},
	}
}
