package schema

const (
	// ObjectClassPKIEnrollmentService names the Active Directory Certificate
	// Services (ADCS) Certification Authority enrollment service object class.
	ObjectClassPKIEnrollmentService = "pKIEnrollmentService"

	// AttrCN names the common name attribute.
	AttrCN = "cn"
	// AttrDisplayName names the human-readable display name attribute.
	AttrDisplayName = "displayName"
	// AttrDNSHostName names the DNS host name attribute on AD objects such as
	// computer and pKIEnrollmentService entries.
	AttrDNSHostName = "dNSHostName"
	// AttrCertificateTemplates names the published certificate template names
	// on a pKIEnrollmentService object.
	AttrCertificateTemplates = "certificateTemplates"
	// AttrCACertificate names the raw DER-encoded CA certificate attribute.
	AttrCACertificate = "cACertificate"
	// AttrCACertificateDN names the CA certificate subject distinguished name.
	AttrCACertificateDN = "cACertificateDN"
	// AttrFlags names the integer flags attribute (for example,
	// pKIEnrollmentService flags).
	AttrFlags = "flags"
)
