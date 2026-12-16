//go:build !windows

package join

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func recoveryFixture(t *testing.T) (*joinTransaction, []byte) {
	t.Helper()
	root := openJoinFixtureRoot(t, t.TempDir())
	if err := root.Chmod(".", 0o700); err != nil {
		t.Fatal(err)
	}
	dir := root.Name()
	path := filepath.Join(dir, "machine.keytab")
	conf := filepath.Join(dir, "krb5.conf")
	kt := keytab.New()
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", []byte("old fixture password"), time.Now(), 7, 18); err != nil {
		t.Fatal(err)
	}
	original, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if writeKeytabErr := root.WriteFile("machine.keytab", original, 0o600); writeKeytabErr != nil {
		t.Fatal(writeKeytabErr)
	}
	if writeConfigErr := root.WriteFile("krb5.conf", []byte("original config\n"), 0o644); writeConfigErr != nil {
		t.Fatal(writeConfigErr)
	}
	tx, err := beginJoinTransaction(t.Context(), "join", "HOST1$@EXAMPLE.COM", path, conf)
	if err != nil {
		t.Fatal(err)
	}
	opts := &resolvedOptions{
		KeytabPath: path, Realm: "EXAMPLE.COM", FQDN: "host1.example.com",
		ComputerPassword: strings.Repeat("x", 16), KeytabPrincipals: []string{"HOST1$", "host/host1.example.com"},
	}
	candidate, err := buildMergedKeytab(opts, 263)
	if err != nil {
		t.Fatal(err)
	}
	if stageErr := tx.stage("candidate.keytab", candidate); stageErr != nil {
		t.Fatal(stageErr)
	}
	if stageConfigErr := tx.stage("candidate.krb5.conf", []byte("candidate config\n")); stageConfigErr != nil {
		t.Fatal(stageConfigErr)
	}
	identity := keytabutil.JoinIdentity{
		Version: 1, Domain: "example.com", Principal: "HOST1$@EXAMPLE.COM",
		ObjectDN: testComputerEntry().DN, ObjectSID: "S-1-5-21-5-7-6-1000",
		ObjectGUID: "04030201-0605-0807-090a-0b0c0d0e0f10", FQDN: "host1.example.com", KVNO: 263,
	}
	body, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.stage("candidate.identity.json", body); err != nil {
		t.Fatal(err)
	}
	tx.record.KVNO, tx.record.KVNOConfirmed = 263, true
	return tx, original
}

func simulateRecoveryPublication(ctx context.Context, tx *joinTransaction) error {
	for _, stage := range []string{"password_attempted", "password_confirmed", "verifying_tgt", "verifying_identity", "candidate_verified"} {
		if stage == "password_attempted" {
			if err := tx.intent(ctx, stage); err != nil {
				return err
			}
		} else if err := tx.save(stage); err != nil {
			return err
		}
	}
	for _, artifact := range []struct {
		path, candidate, stage string
		mode                   os.FileMode
	}{
		{tx.record.Keytab, "candidate.keytab", "keytab", 0o600},
		{tx.record.Krb5Conf, "candidate.krb5.conf", "krb5_conf", 0o644},
		{tx.record.Identity, "candidate.identity.json", "identity", 0o644},
	} {
		if err := tx.publish(ctx, artifact.path, artifact.candidate, artifact.stage, artifact.mode); err != nil {
			return err
		}
	}
	return tx.commit(ctx)
}

func TestRecoveryFaultEveryVerificationAndPublicationStage(t *testing.T) {
	stages := []string{
		"password_attempted", "password_confirmed", "verifying_tgt", "verifying_identity", "candidate_verified",
		"publishing_keytab", "write_keytab", "keytab_published", "publishing_krb5_conf", "write_krb5_conf",
		"krb5_conf_published", "publishing_identity", "write_identity", "identity_published", "published", "remove_pending",
	}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			tx, original := recoveryFixture(t)
			injected := errors.New("injected new fixture secret")
			tx.hook = func(event string) error {
				if event == stage {
					return injected
				}
				return nil
			}
			err := simulateRecoveryPublication(t.Context(), tx)
			if err == nil || !errors.Is(err, injected) {
				t.Fatal("fault was not surfaced", err)
			}
			err = tx.failure(errors.Join(err, tx.finish()))
			if stage == "password_attempted" {
				if errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("failed durable intent reported an AD submission")
				}
				body, readErr := os.ReadFile(tx.record.Keytab)
				if readErr != nil || !bytes.Equal(body, original) {
					t.Fatal("pre-mutation failure changed active keys", readErr)
				}
				if _, statErr := os.Stat(tx.dir); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("unused candidates leaked", statErr)
				}
				return
			}
			if !errors.Is(err, ErrRecoveryRequired) || strings.Contains(err.Error(), "new fixture secret") ||
				!strings.Contains(err.Error(), tx.dir) {
				t.Fatal("partial failure lost recovery evidence or leaked a secret", err)
			}
			root := openJoinFixtureRoot(t, tx.dir)
			for _, name := range []string{"journal.json", "candidate.keytab", "candidate.krb5.conf", "candidate.identity.json"} {
				info, statErr := root.Stat(name)
				if statErr != nil || info.Mode().Perm() != 0o600 {
					t.Fatal("recoverable artifact was lost or exposed", name, statErr)
				}
				body, readErr := root.ReadFile(name)
				if readErr != nil || bytes.Contains(body, []byte("new fixture secret")) {
					t.Fatal("password leaked into recovery evidence", name, readErr)
				}
			}
			if _, readErr := keytabutil.ReadJoinIdentity(tx.record.Keytab); readErr == nil {
				t.Fatal("partial publication admitted a machine runtime")
			}
			if second, secondErr := beginJoinTransaction(t.Context(), "join", tx.record.Principal, tx.record.Keytab, tx.record.Krb5Conf); secondErr == nil {
				if finishErr := second.finish(); finishErr != nil {
					t.Error(finishErr)
				}
				t.Fatal("unresolved recovery allowed another destructive operation")
			}
		})
	}
}

func TestRecoverySuccessfulPublicationAndCleanup(t *testing.T) {
	tx, _ := recoveryFixture(t)
	if err := simulateRecoveryPublication(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.finish(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tx.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("completed operation retained private candidate copies", err)
	}
	if _, err := os.Stat(tx.marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful publication kept pending authority", err)
	}
	for path, mode := range map[string]os.FileMode{tx.record.Keytab: 0o600, tx.record.Krb5Conf: 0o644, tx.record.Identity: 0o644} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal("active publication permissions differ", path, err)
		}
	}
	if os.Geteuid() == 0 {
		identity, err := keytabutil.ReadJoinIdentity(tx.record.Keytab)
		if err != nil || identity == nil || identity.KVNO != 263 {
			t.Fatal("verified publication was not consumable", err)
		}
	}
}

func TestRecoveryRefusesWritableStickyDirectParent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if tx, err := beginJoinTransaction(t.Context(), "join", "HOST1$@EXAMPLE.COM", filepath.Join(dir, "machine.keytab"), ""); err == nil {
		if finishErr := tx.finish(); finishErr != nil {
			t.Error(finishErr)
		}
		t.Fatal("shared writable parent allowed precreated credential destination ownership")
	}
}

func TestRecoveryExclusiveSharedDestinationsAndOutsideChange(t *testing.T) {
	tx, original := recoveryFixture(t)
	defer func() {
		if finishErr := tx.finish(); finishErr != nil {
			t.Error(finishErr)
		}
	}()
	for _, paths := range [][2]string{
		{tx.record.Keytab, tx.record.Krb5Conf},
		{filepath.Join(filepath.Dir(tx.record.Keytab), "another.keytab"), tx.record.Krb5Conf},
	} {
		if second, err := beginJoinTransaction(t.Context(), "join", tx.record.Principal, paths[0], paths[1]); err == nil {
			if finishErr := second.finish(); finishErr != nil {
				t.Error(finishErr)
			}
			t.Fatal("shared active artifact had two owners")
		}
	}
	if err := os.WriteFile(tx.record.Keytab, append(original, 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tx.intent(t.Context(), "password_attempted"); err == nil || tx.mutated {
		t.Fatal("outside credential change was overwritten or submitted")
	}
}

func TestRecoveryProvisionalKeysSurviveUnknownKVNOWithoutPasswordEscrow(t *testing.T) {
	tx, _ := recoveryFixture(t)
	defer func() {
		if finishErr := tx.finish(); finishErr != nil {
			t.Error(finishErr)
		}
	}()
	opts := &resolvedOptions{
		KeytabPath: tx.record.Keytab, Realm: "EXAMPLE.COM", FQDN: "host1.example.com",
		ComputerPassword: strings.Repeat("x", 16), KeytabPrincipals: []string{"HOST1$", "host/host1.example.com"},
	}
	provisional, err := buildMergedKeytab(opts, 1)
	if err != nil {
		t.Fatal(err)
	}
	if stageErr := tx.stage("candidate.keytab", provisional); stageErr != nil {
		t.Fatal(stageErr)
	}
	tx.record.KVNO, tx.record.KVNOConfirmed = 0, false
	if intentErr := tx.intent(t.Context(), "password_attempted"); intentErr != nil {
		t.Fatal(intentErr)
	}
	actual, err := buildMergedKeytab(opts, 263)
	if err != nil {
		t.Fatal(err)
	}
	first, second := keytab.New(), keytab.New()
	if unmarshalErr := first.Unmarshal(provisional); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}
	if unmarshalRecoveredErr := second.Unmarshal(actual); unmarshalRecoveredErr != nil {
		t.Fatal(unmarshalRecoveredErr)
	}
	for index, entry := range first.Entries {
		if entry.KVNO != 1 || second.Entries[index].KVNO != 263 ||
			!bytes.Equal(entry.Key.KeyValue, second.Entries[index].Key.KeyValue) {
			t.Fatal("recoverable provisional AES keys depend on guessed KVNO")
		}
	}
	body, err := os.ReadFile(filepath.Join(tx.dir, "journal.json"))
	if err != nil || bytes.Contains(body, []byte(opts.ComputerPassword)) || !bytes.Contains(body, []byte(`"kvno_confirmed": false`)) {
		t.Fatal("unknown KVNO was assumed authoritative or password was escrowed", err)
	}
}

func TestRecoveryCanceledBeforeAndAfterPasswordIntent(t *testing.T) {
	for _, mutated := range []bool{false, true} {
		t.Run(fmt.Sprint(mutated), func(t *testing.T) {
			tx, original := recoveryFixture(t)
			if mutated {
				if err := tx.intent(t.Context(), "password_attempted"); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			err := tx.publish(ctx, tx.record.Keytab, "candidate.keytab", "keytab", 0o600)
			err = tx.failure(errors.Join(err, tx.finish()))
			if !errors.Is(err, context.Canceled) || errors.Is(err, ErrRecoveryRequired) != mutated {
				t.Fatal("cancellation lost partial-mutation classification", err)
			}
			body, readErr := os.ReadFile(tx.record.Keytab)
			if readErr != nil || !bytes.Equal(body, original) {
				t.Fatal("canceled publication changed active keytab", readErr)
			}
		})
	}
}
