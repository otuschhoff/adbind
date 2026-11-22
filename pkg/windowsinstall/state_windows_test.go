package windowsinstall

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

type nativeInstallationState struct {
	Manifest        string
	Files           map[string]string
	Config          mgr.Config
	Recovery        []mgr.RecoveryAction
	Reset           uint32
	NonCrash        bool
	RebootMessage   string
	RecoveryCommand string
	Provider        logging.EventLogSourceInfo
}

func captureNativeInstallation(t *testing.T, name string, paths windowsplatform.Paths) nativeInstallationState {
	t.Helper()
	sid, err := windowsplatform.ServiceSID(name)
	if err != nil {
		t.Fatal(err)
	}
	n := nativeInstall{plan: &Plan{Paths: paths}, next: installation{SID: sid}}
	body, err := n.readManaged(filepath.Join(paths.DataDir, "installation.json"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	state := nativeInstallationState{Manifest: digest(body), Files: make(map[string]string)}
	var manifest installation
	if decodeManifestErr := json.Unmarshal(body, &manifest); decodeManifestErr != nil {
		t.Fatal(decodeManifestErr)
	}
	for path := range manifest.Files {
		input, readManagedErr := n.readManaged(path, path == filepath.Join(paths.InstallDir, "adbind.exe"))
		if readManagedErr != nil {
			t.Fatal(readManagedErr)
		}
		state.Files[path] = digest(input)
		clear(input)
	}
	manager, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer checkFixtureClose(t, "disconnect fixture SCM manager", manager.Disconnect)
	service, err := manager.OpenService(name)
	if err != nil {
		t.Fatal(err)
	}
	defer checkFixtureClose(t, "close fixture service handle", service.Close)
	state.Config, err = service.Config()
	if err != nil {
		t.Fatal(err)
	}
	state.Recovery, err = service.RecoveryActions()
	if err != nil {
		t.Fatal(err)
	}
	state.Reset, err = service.ResetPeriod()
	if err != nil {
		t.Fatal(err)
	}
	state.NonCrash, err = service.RecoveryActionsOnNonCrashFailures()
	if err != nil {
		t.Fatal(err)
	}
	state.RebootMessage, err = service.RebootMessage()
	if err != nil {
		t.Fatal(err)
	}
	state.RecoveryCommand, err = service.RecoveryCommand()
	if err != nil {
		t.Fatal(err)
	}
	status, err := nativeStatus(service)
	if err != nil || status.CurrentState != uint32(svc.Running) {
		t.Fatal("prior running service was not restored", err)
	}
	state.Provider, err = logging.InspectEventLogSource(name)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func assertNativeInstallation(t *testing.T, before, after nativeInstallationState) {
	t.Helper()
	if !reflect.DeepEqual(before, after) {
		t.Fatal("rollback changed prior files, manifest, SCM, recovery or provider state")
	}
}
