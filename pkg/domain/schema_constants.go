package domain

import "github.com/otuschhoff/adbind/ad/schema"

const (
	attrObjectClass         = schema.AttrObjectClass
	attrUIDNumber           = schema.AttrUIDNumber
	attrGIDNumber           = schema.AttrGIDNumber
	attrMember              = schema.AttrMember
	attrMemberOf            = schema.AttrMemberOf
	attrHighestCommittedUSN = "highestCommittedUSN"
	attrGroupType           = "groupType"
	attrDistinguishedName   = "distinguishedName"
	attrPrimaryGroupID      = "primaryGroupID"

	attrKeySAMAccountName = "samaccountname"
	attrKeyUIDNumber      = "uidnumber"
	attrKeyGIDNumber      = "gidnumber"
	attrKeyObjectSID      = "objectsid"

	objectClassUser  = "user"
	objectClassGroup = "group"
)
