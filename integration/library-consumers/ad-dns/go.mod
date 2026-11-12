module example.test/adbind-ad-dns-consumer

go 1.26.0

toolchain go1.26.11

require (
	github.com/otuschhoff/adbind/ad v0.0.0
	golang.org/x/net v0.60.0
)

require golang.org/x/sys v0.48.0 // indirect

replace github.com/otuschhoff/adbind/ad => ../../../ad
