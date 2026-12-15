package ldapread

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/otuschhoff/ldap/v3"
)

// ValidatePagingControls rejects nil or caller-managed paging controls.
func ValidatePagingControls(request *ldap.SearchRequest) error {
	for _, control := range request.Controls {
		if isNilControl(control) {
			return fmt.Errorf("%w: nil request control", ErrMalformed)
		}

		if control.GetControlType() == ldap.ControlTypePaging {
			return errors.New("caller paging controls conflict with managed paging policy")
		}
	}
	return nil
}

func isNilControl(control ldap.Control) bool {
	value := reflect.ValueOf(control)
	return control == nil || value.Kind() == reflect.Pointer && value.IsNil()
}
