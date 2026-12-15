module example.test/adbind-ldap-consumer

go 1.26.0

toolchain go1.26.12

require github.com/otuschhoff/adbind/ad v0.0.0

require (
	github.com/go-asn1-ber/asn1-ber v1.5.8 // indirect
	github.com/otuschhoff/ldap/v3 v3.5.1 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/otuschhoff/adbind/ad => ../../../ad
