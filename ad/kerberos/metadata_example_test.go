package kerberos_test

import (
	"fmt"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

func ExampleSecurityContextTicketMetadata() {
	report := func(security kerberos.SecurityContext) {
		metadata := kerberos.SecurityContextTicketMetadata(security)
		if metadata.TicketEncryption.ID.Available {
			fmt.Printf("Ticket enctype: %d\n", metadata.TicketEncryption.ID.Value)
		}
		if metadata.SessionKey.ID.Available {
			fmt.Printf("Ticket session-key enctype: %d\n", metadata.SessionKey.ID.Value)
		}
		if metadata.EndTime.Available {
			fmt.Printf("Ticket expiry: %s\n", metadata.EndTime.Value)
		} else {
			fmt.Printf("Ticket expiry unavailable: %s\n", metadata.EndTime.Reason)
		}
	}
	// Pass the application's already-used SMTP context, not a newly acquired
	// ticket. Nil illustrates explicit unavailability without doing any work.
	report(nil)
	// Output: Ticket expiry unavailable: no_context
}
