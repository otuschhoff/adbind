package netgroup

import "github.com/otuschhoff/adbind/pkg/directoryquery"

var ErrSchema = directoryquery.ErrSchema

var sourceProfile = directoryquery.Profile{
	Class: "nisNetgroup", ClassOID: "1.3.6.1.1.1.2.8",
	Attributes: map[string]string{
		"nisNetgroupTriple": "1.3.6.1.1.1.1.14",
		"memberNisNetgroup": "1.3.6.1.1.1.1.13",
	},
}
