package windowsjoin

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/term"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

var (
	w20Consent          = flag.String("w20-consent", "", "Explicit manually elevated disposable-account lifecycle consent")
	w20User             = flag.String("w20-user", "", "Explicit delegated AD authority UPN; password is read only from the terminal")
	w20HostPreflight    = flag.Bool("w20-host-preflight", false, "Read-only local Windows domain/host proof; no AD access or authority input")
	w20ResumeRetained   = flag.Bool("w20-resume-retained", false, "Manually validate and publish only the exact retained disposable operation; no AD credential writes")
	w20ContinueRetained = flag.Bool("w20-continue-retained", false, "Manually continue the exact retained lab campaign after proven publication; never recreate account A")
)

type failedPublication struct{ Store }

func (failedPublication) Publish(context.Context, Record, []byte, *Record) error {
	return errors.New("qualification client-side publication refusal")
}

type nativeCase struct {
	Name   string `json:"name"`
	Result Result `json:"result"`
}

// This entry point is deliberately test-only. The fixed host/DC/account scope
// matches separately granted lab consent and cannot become a production flag.
func TestW20ManualLifecycle(t *testing.T) {
	if *w20Consent == "" {
		t.Skip("requires separately authorized disposable AD accounts and manual elevated execution")
	}
	if *w20Consent != "create-rotate-recover-disposable-accounts" || *w20User == "" ||
		!windows.GetCurrentProcessToken().IsElevated() || !term.IsTerminal(int(os.Stdin.Fd())) {
		t.Fatal("exact consent, delegated user, elevation and secure interactive terminal are required")
	}
	host, _, err := hostNames("eu.example.com")
	if err != nil || !strings.EqualFold(host, "LABD1-NODE01") {
		t.Fatal("this qualification bundle is restricted to the designated consenting lab host", err)
	}
	password, err := ReadAuthorityPassword(os.Stdin, os.Stdout)
	if err != nil || len(password) == 0 {
		clear(password)
		t.Fatal("secure delegated-authority input failed")
	}
	defer clear(password)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(programData, fmt.Sprintf("adbind-w20-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if *w20ContinueRetained {
		root = `C:\ProgramData\adbind-w20-4924-1791825932236428400`
	}
	dir, _, err := windowsplatform.OpenAdminDirectory(root, !*w20ContinueRetained)
	if err != nil {
		t.Fatal(err)
	}
	if closeDirectoryErr := dir.Close(); closeDirectoryErr != nil {
		t.Fatal(closeDirectoryErr)
	}
	report := struct {
		SchemaVersion int          `json:"schema_version"`
		Host          string       `json:"host"`
		DC            string       `json:"dc"`
		Root          string       `json:"evidence_root"`
		Cases         []nativeCase `json:"cases"`
		Complete      bool         `json:"complete"`
		Cleanup       string       `json:"cleanup"`
	}{
		SchemaVersion: 1, Host: "LABD1-NODE01", DC: "labd1dc01.eu.example.com",
		Root: root, Cleanup: "administrator_cleanup_required; no automatic account deletion",
	}
	defer func() {
		encoded, marshalReportErr := json.MarshalIndent(report, "", "  ")
		if marshalReportErr != nil {
			t.Error("native report encoding failed", marshalReportErr)
			return
		}
		dir, _, openDirectoryErr := windowsplatform.OpenAdminDirectory(root, false)
		if openDirectoryErr != nil {
			t.Error("native report directory validation failed", openDirectoryErr)
			return
		}
		reportName := "report.json"
		if *w20ContinueRetained {
			reportName = "continuation-report.json"
		}
		file, openReportErr := dir.OpenFile(reportName, true, false)
		if openReportErr != nil {
			t.Error("native report creation failed", openReportErr)
		} else {
			writeQualificationReport(t, file, encoded)
		}
		if closeDirectoryErr := dir.Close(); closeDirectoryErr != nil {
			t.Error("native report anchor cleanup failed", closeDirectoryErr)
		}
		fmt.Println(string(encoded))
	}()
	options := func(account string) Options {
		sub := filepath.Join(root, strings.TrimSuffix(account, "$"))
		return Options{
			Domain: "eu.example.com", Server: report.DC, Account: account,
			OU: "CN=Computers,DC=eu,DC=example,DC=com", User: *w20User, Timeout: time.Minute,
			Keytab: filepath.Join(sub, "machine.keytab"), OwnershipRecord: filepath.Join(sub, "ownership.json"),
		}
	}
	run := func(name string, o Options, expected string) Result {
		t.Helper()
		result, runNativeErr := runNative(ctx, nil, o, password)
		report.Cases = append(report.Cases, nativeCase{Name: name, Result: result})
		if result.Status != expected || expected == "published" && runNativeErr != nil ||
			expected != "published" && runNativeErr == nil {
			t.Fatalf("%s: expected %s, got %+v; %v", name, expected, result, runNativeErr)
		}
		return result
	}
	a := options("ADBW20T01$")
	var created Result
	if *w20ContinueRetained {
		prior := requireRetainedPublication(ctx, t, a)
		requireUnusedQualificationAccount(ctx, t, options("ADBW20T02$"), password)
		created = result(prior, "published")
		report.Cases = append(report.Cases, nativeCase{Name: "retained-published-account-a", Result: created})
	} else {
		created = run("new-account-a", a, "published")
	}
	// Source publication must be compatible with the existing service-enable
	// private-input reader, without installing or starting any service.
	input, err := windowsplatform.OpenPrivateFile(a.Keytab, false)
	if err != nil {
		t.Fatal("published keytab is not readable through the protected installer input API", err)
	}
	if closeInputErr := input.Close(); closeInputErr != nil {
		t.Fatal(closeInputErr)
	}
	run("duplicate-a-refused", a, "failed")
	a.Rotate, a.AcknowledgeAccountChange = true, true
	a.AccountGUID, a.AccountSID = created.AccountGUID, created.AccountSID
	rotated := run("rotate-a", a, "published")
	if rotated.KVNO <= created.KVNO {
		t.Fatal("rotation did not confirm an increased selected-DC KVNO")
	}
	a.Rotate, a.AdoptExisting = false, true
	adopted := run("explicit-owned-adoption-a", a, "published")
	if adopted.KVNO <= rotated.KVNO {
		t.Fatal("explicit adoption did not confirm fresh AES credentials")
	}
	b := options("ADBW20T02$")
	p, err := ValidateWindowsOptions(b)
	if err != nil {
		t.Fatal(err)
	}
	short, dns, err := hostNames(p.Domain)
	if err != nil {
		t.Fatal(err)
	}
	store, err := openDiskStore(b, true)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := connectAuthority(ctx, nil, p, "", short, dns, password)
	if err != nil {
		t.Fatal(errors.Join(err, store.Close()))
	}
	refused, refuseErr := (Lifecycle{Remote: remote, Store: failedPublication{Store: store}}).Run(ctx, p, b)
	closeRemoteErr := remote.conn.Close()
	closeErr := store.Close()
	report.Cases = append(report.Cases, nativeCase{Name: "client-publication-refusal-b", Result: refused})
	if !errors.Is(refuseErr, ErrRecoveryRequired) || refused.Status != "recovery_required" || closeRemoteErr != nil || closeErr != nil {
		t.Fatal("client publication refusal did not retain explicit recovery", refuseErr, closeRemoteErr, closeErr)
	}
	b.Resume = refused.OperationID
	b.Account, b.OU, b.Keytab = "", "", ""
	resumed := run("resume-b-without-password-write", b, "published")
	if resumed.KVNO != refused.KVNO || resumed.AccountGUID != refused.AccountGUID || resumed.AccountSID != refused.AccountSID {
		t.Fatal("resume changed remote identity/key version")
	}
	report.Complete = true
}

func writeQualificationReport(t *testing.T, file *os.File, encoded []byte) {
	t.Helper()
	if n, err := file.Write(encoded); err != nil || n != len(encoded) {
		t.Error("native report write failed", err)
	}
	if err := file.Sync(); err != nil {
		t.Error("native report flush failed", err)
	}
	if err := file.Close(); err != nil {
		t.Error("native report close failed", err)
	}
}

func requireRetainedPublication(ctx context.Context, t *testing.T, a Options) Record {
	t.Helper()
	store, openStoreErr := openDiskStore(a, false)
	if openStoreErr != nil {
		t.Fatal("retained publication directory unavailable", openStoreErr)
	}
	prior, readErr := store.Ownership(ctx)
	closeErr := store.Close()
	if readErr != nil || closeErr != nil || validateRecord(prior) != nil || prior.Stage != Published ||
		prior.OperationID != "7f4db0e21351bde02b06b0bda444011c" ||
		prior.Object.GUID != "aaaaaaaa-0000-4000-8000-000000000002" ||
		prior.Object.SID != "S-1-5-21-647557796-3002075530-702996772-33603" ||
		prior.Object.KVNO != 2 || prior.Plan.Keytab != a.Keytab || prior.Plan.OwnershipRecord != a.OwnershipRecord {
		t.Fatal("exact retained published operation cannot be proven", readErr, closeErr)
	}
	return prior
}

func requireUnusedQualificationAccount(ctx context.Context, t *testing.T, opts Options, password []byte) {
	t.Helper()
	p, err := ValidateWindowsOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	short, dns, err := hostNames(p.Domain)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := connectAuthority(ctx, nil, p, "", short, dns, password)
	if err != nil {
		t.Fatal(err)
	}
	_, existing, preflightErr := remote.Preflight(ctx, p)
	closeRemoteErr := remote.conn.Close()
	if preflightErr != nil || closeRemoteErr != nil || existing != nil {
		t.Fatal("account B must be absent before continuing; no mutation permitted", preflightErr, closeRemoteErr)
	}
}

func TestW20MutationGateDoesNotConsumeCredentials(t *testing.T) {
	secret := []byte("DO-NOT-CONSUME")
	defer clear(secret)
	if _, err := RunWindows(t.Context(), nil, Options{}, secret); !errors.Is(err, ErrUnqualified) ||
		string(secret) != "DO-NOT-CONSUME" {
		t.Fatal("unqualified mutation gate is not fail-closed")
	}
}

func TestW20ReadOnlyHostPreflight(t *testing.T) {
	if !*w20HostPreflight {
		t.Skip("explicit local read-only lab preflight flag required")
	}
	short, dns, err := hostNames("eu.example.com")
	if err != nil || !strings.EqualFold(short, "LABD1-NODE01") ||
		!strings.EqualFold(dns, "labd1-node01.eu.example.com") {
		t.Fatal("native local host/domain proof failed", short, dns, err)
	}
	if _, _, err := hostNames("incorrect.example.com"); err == nil {
		t.Fatal("incorrect DNS domain passed native joined-domain proof")
	}
	t.Log("confirmed joined NetBIOS/DNS mapping and exact physical host; incorrect domain refused; no AD access or credentials")
}

func TestW20ManualRetainedResume(t *testing.T) {
	if !*w20ResumeRetained {
		t.Skip("requires manual consent to validate and publish the exact retained operation")
	}
	if *w20Consent != "resume-retained-disposable-operation" || *w20User == "" ||
		!windows.GetCurrentProcessToken().IsElevated() || !term.IsTerminal(int(os.Stdin.Fd())) {
		t.Fatal("exact resume consent, authority, elevation and secure interactive terminal required")
	}
	host, _, err := hostNames("eu.example.com")
	if err != nil || !strings.EqualFold(host, "LABD1-NODE01") {
		t.Fatal("retained resume is restricted to the consenting host", err)
	}
	o := Options{
		Domain: "eu.example.com", Server: "labd1dc01.eu.example.com", User: *w20User,
		Timeout: time.Minute, Resume: "7f4db0e21351bde02b06b0bda444011c",
		OwnershipRecord: `C:\ProgramData\adbind-w20-4924-1791825932236428400\ADBW20T01\ownership.json`,
	}
	store, err := openDiskStore(o, false)
	if err != nil {
		t.Fatal("retained protected directory unavailable", err)
	}
	record, candidate, loadErr := store.Load(t.Context(), o.Resume)
	clear(candidate)
	closeErr := store.Close()
	if loadErr != nil || closeErr != nil || record.Object.GUID != "aaaaaaaa-0000-4000-8000-000000000002" ||
		record.Object.SID != "S-1-5-21-647557796-3002075530-702996772-33603" ||
		record.Plan.Account != "ADBW20T01$" || record.Plan.Domain != o.Domain || record.Plan.Server != o.Server ||
		record.Plan.Keytab != `C:\ProgramData\adbind-w20-4924-1791825932236428400\ADBW20T01\machine.keytab` {
		t.Fatal("exact retained operation identity/paths cannot be proven", loadErr, closeErr)
	}
	password, err := ReadAuthorityPassword(os.Stdin, os.Stdout)
	defer clear(password)
	if err != nil || len(password) == 0 {
		t.Fatal("secure authority input failed")
	}
	res, err := runNative(t.Context(), nil, o, password)
	encoded, encodeErr := json.Marshal(res)
	if encodeErr != nil {
		t.Fatal("non-secret result encoding failed", encodeErr)
	}
	fmt.Println(string(encoded))
	if err != nil || res.Status != "published" || res.AccountGUID != record.Object.GUID ||
		res.AccountSID != record.Object.SID || res.KVNO != record.Object.KVNO {
		t.Fatal("retained candidate resume failed; preserve evidence and do not retry creation", err)
	}
	input, err := windowsplatform.OpenPrivateFile(res.Keytab, false)
	if err != nil {
		t.Fatal("published candidate failed installer-input compatibility", err)
	}
	if err := input.Close(); err != nil {
		t.Fatal("published input close failed", err)
	}
	t.Log("exact retained candidate validated and published; unchanged GUID/SID/KVNO; no password reset, recreation or service changes")
}
