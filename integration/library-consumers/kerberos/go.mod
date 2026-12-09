module example.test/adbind-kerberos-consumer

go 1.26.0

toolchain go1.26.11

require github.com/otuschhoff/adbind/ad v0.0.0

require (
	github.com/otuschhoff/gokrb5/v9 v9.0.1 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace github.com/otuschhoff/adbind/ad => ../../../ad
