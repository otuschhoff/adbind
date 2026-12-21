package adctl

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/pki"
)

func newPKIDiscoverCmd(cfg *pkiConfig) *cobra.Command {
	var showTemplates bool

	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Discover ADCS Certification Authorities (pKIEnrollmentService) from Active Directory",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmdContext(cmd)
			out := cmd.OutOrStdout()
			services, err := cfg.discoverEnrollmentServices(ctx, "")
			if err != nil {
				return err
			}
			if strings.TrimSpace(cfg.host) != "" {
				services = pki.MatchEnrollmentServicesForHost(ctx, services, cfg.host)
			}
			if len(services) == 0 {
				_, _ = fmt.Fprintln(out, "No ADCS Enrollment Services found.")
				return nil
			}
			writeEnrollmentServices(out, services, showTemplates)
			return nil
		},
	}

	cmd.Flags().BoolVar(&showTemplates, "templates", false, "Print published certificate template names for each CA")
	return cmd
}

func writeEnrollmentServices(out io.Writer, services []directory.EnrollmentService, showTemplates bool) {
	for i, svc := range services {
		if i > 0 {
			_, _ = fmt.Fprintln(out)
		}
		_, _ = fmt.Fprintf(out, "CA Name:      %s\n", svc.Name)
		if svc.DisplayName != "" && svc.DisplayName != svc.Name {
			_, _ = fmt.Fprintf(out, "Display Name: %s\n", svc.DisplayName)
		}
		_, _ = fmt.Fprintf(out, "DNS Host:     %s\n", svc.DNSHostName)
		_, _ = fmt.Fprintf(out, "DN:           %s\n", svc.DN)
		_, _ = fmt.Fprintf(out, "Flags:        0x%08x\n", uint32(svc.Flags)) //nolint:gosec // ADCS flags bitmask displayed as 32-bit hex.
		_, _ = fmt.Fprintf(out, "Templates:    %d\n", len(svc.CertificateTemplates))
		if showTemplates {
			for _, tmpl := range svc.CertificateTemplates {
				_, _ = fmt.Fprintf(out, "  - %s\n", tmpl)
			}
		}
	}
}
