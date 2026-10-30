module github.com/otuschhoff/adbind

go 1.26.0

toolchain go1.26.9

require (
	github.com/Microsoft/go-winio v0.6.2
	github.com/coreos/go-systemd/v22 v22.5.0
	github.com/fatih/color v1.16.0
	github.com/go-asn1-ber/asn1-ber v1.5.8-0.20250403174932-29230038a667
	github.com/go-ldap/ldap/v3 v3.4.6
	github.com/go-ole/go-ole v1.3.0
	github.com/godbus/dbus/v5 v5.2.4
	github.com/jcmturner/gofork v1.7.6
	github.com/otuschhoff/adbind/ad v0.0.0
	github.com/otuschhoff/gokrb5/v8 v8.5.3
	github.com/spf13/cobra v1.8.1
	github.com/spf13/pflag v1.0.6
	go.etcd.io/bbolt v1.4.3
	golang.org/x/crypto v0.57.0
	golang.org/x/net v0.60.0
	golang.org/x/sys v0.48.0
	golang.org/x/term v0.46.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/Azure/go-ntlmssp v0.1.1 // indirect
	github.com/github/smimesign v0.2.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/hashicorp/go-uuid v1.0.3 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/jcmturner/aescts/v2 v2.0.0 // indirect
	github.com/jcmturner/dnsutils/v2 v2.0.0 // indirect
	github.com/jcmturner/goidentity/v6 v6.0.1 // indirect
	github.com/jcmturner/rpc/v2 v2.0.3 // indirect
	github.com/kr/pretty v0.3.1 // indirect
	github.com/mattn/go-colorable v0.1.13 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/rogpeppe/go-internal v1.13.1 // indirect
	golang.org/x/sync v0.19.0 // indirect
	gopkg.in/check.v1 v1.0.0-20201130134442-10cb98267c6c // indirect
)

replace github.com/go-ldap/ldap/v3 => github.com/otuschhoff/ldap/v3 v3.0.0-20260212000640-570560be831a

// Development bootstrap only; not evidence of SDK publishability.
replace github.com/otuschhoff/adbind/ad => ./ad
