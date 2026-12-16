package schema

const (
	// ObjectClassGroupPolicyContainer names the Active Directory Group Policy
	// Object container class stored under CN=Policies,CN=System,<domainDN>.
	ObjectClassGroupPolicyContainer = "groupPolicyContainer"

	// AttrGPCFileSysPath names the UNC path to the GPO's SYSVOL folder.
	AttrGPCFileSysPath = "gPCFileSysPath"
	// AttrGPCFunctionalityVersion names the GPO schema/functionality version.
	AttrGPCFunctionalityVersion = "gPCFunctionalityVersion"
	// AttrGPCMachineExtensionNames names the computer-side CSE GUID list.
	AttrGPCMachineExtensionNames = "gPCMachineExtensionNames"
	// AttrGPCUserExtensionNames names the user-side CSE GUID list.
	AttrGPCUserExtensionNames = "gPCUserExtensionNames"
	// AttrGPCWQLFilter names the linked WMI filter reference on a GPO.
	AttrGPCWQLFilter = "gPCWQLFilter"
	// AttrGPLink names the ordered GPO link list on a domain, OU, or site.
	AttrGPLink = "gPLink"
	// AttrGPOptions names the GPO inheritance options bitmask on a container
	// (bit 0 = Block Policy Inheritance).
	AttrGPOptions = "gPOptions"
	// AttrVersionNumber names the packed 32-bit GPO version attribute
	// (upper 16 bits = user version, lower 16 bits = computer version).
	AttrVersionNumber = "versionNumber"
	// AttrWhenCreated names the object creation GeneralizedTime attribute.
	AttrWhenCreated = "whenCreated"
	// AttrWhenChanged names the object last-modification GeneralizedTime attribute.
	AttrWhenChanged = "whenChanged"
)
