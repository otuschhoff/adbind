module example.test/adbind-dns-consumer

go 1.26.0

toolchain go1.26.10

require (
	github.com/otuschhoff/adbind/ad v0.0.0
	golang.org/x/net v0.60.0
)

replace github.com/otuschhoff/adbind/ad => ../../../ad
