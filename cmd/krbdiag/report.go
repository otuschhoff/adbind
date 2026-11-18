package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/gokrb5/v8/messages"
)

func finishDiagnosticCommand(cmd *cobra.Command, report string, operationErr error) error {
	if operationErr != nil {
		return operationErr
	}
	return reportDiagnosticResult(cmd.Context(), cmd.ErrOrStderr(), report)
}

func formatTGSReport(spn string, ticket *messages.Ticket, keyType int32, expiry string) string {
	return formatDiagnosticReport(
		fmt.Sprintf("[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)",
			stripSPNRealm(spn), ticket.Realm, ticket.EncPart.EType, ticket.EncPart.KVNO, expiry),
		"",
		"[SUCCESS] TGS ticket acquired successfully",
		"SPN: "+spn,
		"Realm: "+ticket.Realm,
		fmt.Sprintf("Encryption type: %d", ticket.EncPart.EType),
		fmt.Sprintf("Key version number: %d", ticket.EncPart.KVNO),
		"Expires: "+expiry,
		fmt.Sprintf("Encrypted part length: %d bytes", len(ticket.EncPart.Cipher)),
		fmt.Sprintf("Session key type: %d", keyType),
	)
}

func formatDiagnosticReport(lines ...string) string {
	var text strings.Builder
	logger := log.New(&text, "", log.LstdFlags)
	for _, line := range lines {
		logger.Print(line)
	}
	return text.String()
}

func reportDiagnosticResult(ctx context.Context, out io.Writer, report string) error {
	if err := diagnosticContextError(ctx); err != nil {
		return err
	}

	n, err := io.WriteString(out, report)
	if err == nil && n != len(report) {
		err = io.ErrShortWrite
	}
	if err != nil {
		err = fmt.Errorf("diagnostic completed, but result output failed: %w", err)
	}
	return errors.Join(err, diagnosticContextError(ctx))
}
