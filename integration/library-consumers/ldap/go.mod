module example.test/adbind-ldap-consumer

go 1.26.0

toolchain go1.26.11

require github.com/otuschhoff/adbind/ad v0.0.0

require (
	github.com/Azure/go-ntlmssp v0.1.1 // indirect
	github.com/go-asn1-ber/asn1-ber v1.5.8 // indirect
	github.com/go-ldap/ldap/v3 v3.4.13-0.20260212000640-570560be831a // indirect
	github.com/google/uuid v1.6.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/otuschhoff/adbind/ad => ../../../ad
