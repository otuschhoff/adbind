package netgroup

import "github.com/otuschhoff/adbind/pkg/directoryquery"

// ErrSchema reports a protected source schema mismatch.
var ErrSchema = directoryquery.ErrSchema

func sourceProfile() directoryquery.Profile {
	return directoryquery.Profile{
		Class: "nisNetgroup", ClassOID: "1.3.6.1.1.1.2.8",
		Attributes: map[string]string{
			"nisNetgroupTriple": "1.3.6.1.1.1.1.14",
			"memberNisNetgroup": "1.3.6.1.1.1.1.13",
		},
	}
}
