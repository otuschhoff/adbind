module example.test/adbind-combined-consumer

go 1.26.0

toolchain go1.26.12

require (
	github.com/go-asn1-ber/asn1-ber v1.5.8
	github.com/go-ldap/ldap/v3 v3.4.13-0.20260212000640-570560be831a
	github.com/otuschhoff/adbind/ad v0.0.0
)

require (
	github.com/Azure/go-ntlmssp v0.1.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/otuschhoff/gokrb5/v9 v9.2.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/otuschhoff/adbind/ad => ../../../ad
