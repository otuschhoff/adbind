package sspimachine

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func TestSSPINativeProviderRejectsOrdinaryProcessBeforeCredentials(t *testing.T) {
	opts := Options{
		Domain: "example.test", DC: "dc.example.test", Protection: "gss_seal",
		ServiceName: "adbind-w19-offline-test",
	}
	sid, err := windowsplatform.ServiceSID(opts.ServiceName)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.String() == sid {
		t.Skip("ordinary-process negative fixture cannot run under its reserved virtual account")
	}
	owner, _, err := (nativeProvider{}).acquire(t.Context(), opts)
	if owner != nil || err == nil || !strings.Contains(err.Error(), "actual virtual service account") {
		t.Fatal("ordinary process reached SSPI acquisition", err)
	}
}
