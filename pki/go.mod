module github.com/otuschhoff/adbind/pki

go 1.26.0

toolchain go1.26.12

require (
	github.com/oiweiwei/go-math v1.0.0
	github.com/oiweiwei/go-smb2.fork v1.0.2
	github.com/otuschhoff/adbind/ad v0.62.0
	github.com/otuschhoff/gokrb5/v9 v9.2.0
	golang.org/x/net v0.65.0
	golang.org/x/text v0.45.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/Azure/go-ntlmssp v0.1.1 // indirect
	github.com/geoffgarside/ber v1.1.0 // indirect
	github.com/go-asn1-ber/asn1-ber v1.5.8 // indirect
	github.com/go-ldap/ldap/v3 v3.4.13-0.20260212000640-570560be831a // indirect
	github.com/google/uuid v1.6.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// Development bootstrap only; not evidence of SDK publishability.
replace github.com/otuschhoff/adbind/ad => ../ad
