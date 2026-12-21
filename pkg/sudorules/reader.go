package sudorules

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

func sudoProfile() directoryquery.Profile {
	return directoryquery.Profile{Class: "sudoRole", ClassOID: "1.3.6.1.4.1.15953.9.2.1", Attributes: map[string]string{
		"cn": "2.5.4.3", "sudoUser": "1.3.6.1.4.1.15953.9.1.1", "sudoHost": "1.3.6.1.4.1.15953.9.1.2",
		"sudoCommand": "1.3.6.1.4.1.15953.9.1.3", "sudoRunAs": "1.3.6.1.4.1.15953.9.1.4", "sudoOption": "1.3.6.1.4.1.15953.9.1.5",
		"sudoRunAsUser": "1.3.6.1.4.1.15953.9.1.6", "sudoRunAsGroup": "1.3.6.1.4.1.15953.9.1.7",
		"sudoNotBefore": "1.3.6.1.4.1.15953.9.1.8", "sudoNotAfter": "1.3.6.1.4.1.15953.9.1.9", "sudoOrder": "1.3.6.1.4.1.15953.9.1.10",
	}}
}

// Read loads and validates the complete sudo candidate projection beneath base.
func Read(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string) ([]Rule, error) {
	records, err := directoryquery.Read(ctx, appLogger, session, base, sudoProfile(), func(entry *ldap.Entry) (Rule, error) {
		name, err := ldapattr.SingleAttribute(entry, "cn")
		if err != nil {
			return Rule{}, fmt.Errorf("read directory sudo rule name: %w", err)
		}
		item := Rule{Name: name, Attributes: make([]Attribute, 0, len(sudoAttributeNames))}
		for _, attribute := range sudoAttributeNames {
			if values := entry.GetEqualFoldAttributeValues(attribute); len(values) > 0 {
				item.Attributes = append(item.Attributes, Attribute{Name: attribute, Values: values})
			}
		}
		valid, err := Validate([]Rule{item})
		if err != nil {
			return Rule{}, err
		}
		return valid[0], nil
	})
	if err != nil {
		return nil, fmt.Errorf("read directory sudo rule census: %w", err)
	}
	return Validate(records)
}
