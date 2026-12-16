package schema

const (
	// ObjectClassFTDfs names the domain-based DFS v1 namespace object class.
	ObjectClassFTDfs = "fTDfs"
	// ObjectClassMSDFSNamespaceAnchor names the DFS v2 container anchor class.
	ObjectClassMSDFSNamespaceAnchor = "msDFS-NamespaceAnchor"
	// ObjectClassMSDFSNamespaceV2 names the domain-based DFS v2 namespace object class.
	ObjectClassMSDFSNamespaceV2 = "msDFS-Namespacev2"
	// ObjectClassMSDFSLinkV2 names a DFS v2 folder/link object under a namespace.
	ObjectClassMSDFSLinkV2 = "msDFS-Linkv2"
	// ObjectClassMSDFSDeletedLinkV2 names a tombstoned DFS v2 link object.
	ObjectClassMSDFSDeletedLinkV2 = "msDFS-DeletedLinkv2"

	// AttrRemoteServerName names the UNC root target attribute on DFS namespace objects.
	AttrRemoteServerName = "remoteServerName"
	// AttrPKT names the DFS v1 Partition Knowledge Table binary attribute.
	AttrPKT = "pKT"
	// AttrMSDFSLinkPathV2 names the relative link path on an msDFS-Linkv2 object.
	AttrMSDFSLinkPathV2 = "msDFS-LinkPathv2"
	// AttrMSDFSShortNameLinkPath names the 8.3 short link path on a DFS link.
	AttrMSDFSShortNameLinkPath = "msDFS-ShortNameLinkPath"
	// AttrMSDFSTargetListV2 names the UTF-16LE XML target list blob on DFS v2 objects.
	AttrMSDFSTargetListV2 = "msDFS-TargetListv2"
	// AttrMSDFSCommentV2 names the optional comment on DFS v2 namespace/link objects.
	AttrMSDFSCommentV2 = "msDFS-Commentv2"
	// AttrMSDFSTTL names the referral TTL (seconds) on DFS v2 namespace/link objects.
	AttrMSDFSTTL = "msDFS-Ttlv2"
	// AttrMSDFSPropertiesV2 names the properties bitmask on DFS v2 objects.
	AttrMSDFSPropertiesV2 = "msDFS-Propertiesv2"
	// AttrMSDFSNamespaceIdentityGUIDV2 names the namespace identity GUID.
	AttrMSDFSNamespaceIdentityGUIDV2 = "msDFS-NamespaceIdentityGUIDv2"
	// AttrMSDFSLinkIdentityGUIDV2 names the link identity GUID.
	AttrMSDFSLinkIdentityGUIDV2 = "msDFS-LinkIdentityGUIDv2"
)
