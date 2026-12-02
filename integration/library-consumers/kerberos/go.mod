module example.test/adbind-kerberos-consumer

go 1.26.0

toolchain go1.26.11

require github.com/otuschhoff/adbind/ad v0.0.0

require (
	github.com/github/smimesign v0.2.0 // indirect
	github.com/hashicorp/go-uuid v1.0.3 // indirect
	github.com/jcmturner/aescts/v2 v2.0.0 // indirect
	github.com/jcmturner/dnsutils/v2 v2.0.0 // indirect
	github.com/jcmturner/gofork v1.7.6 // indirect
	github.com/jcmturner/goidentity/v6 v6.0.1 // indirect
	github.com/jcmturner/rpc/v2 v2.0.3 // indirect
	github.com/otuschhoff/gokrb5/v8 v8.5.4 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace github.com/otuschhoff/adbind/ad => ../../../ad
