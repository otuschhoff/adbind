module example.test/adbind-ad-dns-consumer

go 1.26.0

toolchain go1.26.12

require (
	github.com/otuschhoff/adbind/ad v0.0.0
	golang.org/x/net v0.65.0
)

require golang.org/x/sys v0.51.0 // indirect

replace github.com/otuschhoff/adbind/ad => ../../../ad
