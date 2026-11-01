module example.test/adbind-discovery-consumer

go 1.26.0

toolchain go1.26.10

require github.com/otuschhoff/adbind/ad v0.0.0

require golang.org/x/net v0.60.0 // indirect

replace github.com/otuschhoff/adbind/ad => ../../../ad
