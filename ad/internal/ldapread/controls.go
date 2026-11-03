package ldapread

import (
	"fmt"
	"reflect"

	"github.com/go-ldap/ldap/v3"
)

func ValidatePagingControls(request *ldap.SearchRequest) error {
	for _, control := range request.Controls {
		if control == nil || reflect.ValueOf(control).Kind() == reflect.Pointer && reflect.ValueOf(control).IsNil() {
			return fmt.Errorf("%w: nil request control", ErrMalformed)
		}
		if control.GetControlType() == ldap.ControlTypePaging {
			return fmt.Errorf("caller paging controls conflict with managed paging policy")
		}
	}
	return nil
}
