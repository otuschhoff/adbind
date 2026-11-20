package windowsjoin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/types"
)

type fixture struct {
	plan          Plan
	host          Identity
	object        *Identity
	record        Record
	prior         *Record
	candidate     []byte
	published     []byte
	events        []string
	failAt        string
	deleteErr     error
	changeOnRead  bool
	authAdvance   bool
	ambiguous     bool
	cancel        context.CancelFunc
	observedKey   []byte
	compensations int
	deadline      time.Duration
}

func newFixture(t *testing.T) (*fixture, Options) {
	t.Helper()
	o := testOptions()
	p, err := BuildPlan(o, "WINDOWSHOST")
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{plan: p, host: Identity{
		GUID: "22222222-2222-2222-2222-222222222222",
		SID:  "S-1-5-21-5-7-6-1000",
	}}, o
}

func (f *fixture) step(ctx context.Context, name string) error {
	f.events = append(f.events, name)
	if err := ctx.Err(); err != nil {
		return err
	}
	if name == f.failAt {
		if f.cancel != nil {
			f.cancel()
		}
		return errors.New("secret-bearing upstream diagnostic: DO-NOT-LOG")
	}
	return nil
}

func (f *fixture) Preflight(ctx context.Context, p Plan) (Identity, *Identity, error) {
	if err := f.step(ctx, "preflight"); err != nil {
		return Identity{}, nil, err
	}
	return f.host, f.object, nil
}

func (f *fixture) Create(ctx context.Context, p Plan, id string) (Identity, error) {
	err := f.step(ctx, "create")
	if err != nil {
		if f.ambiguous {
			f.object = &Identity{
				GUID: "11111111-1111-1111-1111-111111111111",
				SID:  "S-1-5-21-5-7-6-1001", DN: "CN=ADBW20T01," + p.OU, Account: p.Account, USN: "100",
			}
		}
		return Identity{}, err
	}
	f.object = &Identity{
		GUID: "11111111-1111-1111-1111-111111111111",
		SID:  "S-1-5-21-5-7-6-1001", DN: "CN=ADBW20T01," + p.OU, Account: p.Account, USN: "100",
	}
	return *f.object, nil
}

func (f *fixture) SetPassword(ctx context.Context, p Plan, identity Identity, secret []byte) (Identity, error) {
	f.observedKey = secret
	if len(secret) < 32 {
		return Identity{}, errors.New("weak generated password")
	}
	err := f.step(ctx, "password")
	if err != nil && !f.ambiguous {
		return Identity{}, err
	}
	f.object.USN, f.object.KVNO = "101", f.object.KVNO+1
	if err != nil {
		return Identity{}, err
	}
	return *f.object, nil
}

func fixtureKeytab(p Plan, object Identity) []byte {
	k := keytab.New()
	k.Entries = []keytab.Entry{{
		Principal: keytab.Principal{Realm: p.Realm, Components: []string{p.Account}, NameType: 1},
		KVNO:      object.KVNO, Timestamp: time.Now(), Key: types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)},
	}}
	data, err := k.Marshal()
	if err != nil {
		panic(err)
	}
	return data
}

func (f *fixture) DeriveKeytab(ctx context.Context, p Plan, object Identity, secret []byte) ([]byte, error) {
	if err := f.step(ctx, "derive"); err != nil {
		return nil, err
	}
	if f.authAdvance {
		f.object.USN = "102"
	}
	return fixtureKeytab(p, object), nil
}

func (f *fixture) Validate(ctx context.Context, p Plan, object Identity, candidate []byte) (Identity, error) {
	if err := f.step(ctx, "validate"); err != nil {
		return Identity{}, err
	}
	if !sameVersion(object, *f.object) {
		if !f.authAdvance || !sameObject(object, *f.object) || object.KVNO != f.object.KVNO ||
			confirmAuthenticationAdvance(object.USN, f.object.USN,
				[]string{metadataForTest("lastLogonTimestamp", f.object.USN)}) != nil {
			return Identity{}, errors.New("unproven version advance")
		}
	}

	return *f.object, nil
}

func TestLifecycleAuthenticationAdvance(t *testing.T) {
	f, o := newFixture(t)
	f.authAdvance = true
	res, err := (Lifecycle{Remote: f, Store: f}).Run(t.Context(), f.plan, o)
	if err != nil || res.Status != "published" || f.record.Object.USN != "102" {
		t.Fatal("authenticated advance was not durably published", res, err)
	}
}

func TestResumeAuthenticationAdvance(t *testing.T) {
	f, o := newFixture(t)
	f.failAt = "publish"
	if _, err := (Lifecycle{Remote: f, Store: f}).Run(t.Context(), f.plan, o); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("failed publication did not retain recovery", err)
	}
	f.failAt, f.authAdvance, f.events = "", true, nil
	f.object.USN = "102"
	o.Resume, o.Account, o.OU, o.Keytab = f.record.OperationID, "", "", ""
	p, err := BuildPlan(o, "WINDOWSHOST")
	if err != nil {
		t.Fatal(err)
	}
	res, err := (Lifecycle{Remote: f, Store: f}).Resume(t.Context(), p, o.Resume)
	if err != nil || res.Status != "published" || f.record.Object.USN != "102" {
		t.Fatal("proven authentication advance blocked resume", res, err)
	}
	for _, event := range f.events {
		if event == "create" || event == "password" || event == "derive" || event == "delete" {
			t.Fatal("resume attempted credential mutation", f.events)
		}
	}
}

func (f *fixture) ReadIdentity(ctx context.Context, p Plan, identity Identity) (Identity, error) {
	if err := f.step(ctx, "read"); err != nil {
		return Identity{}, err
	}
	if f.object == nil {
		return Identity{}, os.ErrNotExist
	}
	current := *f.object
	if f.changeOnRead {
		current.USN = "999"
	}
	return current, nil
}

func (f *fixture) CompareDelete(ctx context.Context, p Plan, identity Identity, id string) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("compensation is unbounded")
	}
	f.deadline = time.Until(deadline)
	if err := f.step(ctx, "delete"); err != nil {
		return err
	}
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if f.record.Stage != Compensating || f.record.OperationID != id || !f.record.NewObject ||
		!sameVersion(identity, *f.object) {
		return errors.New("unsafe compensation")
	}
	f.object = nil
	f.compensations++
	return nil
}

func (f *fixture) Begin(ctx context.Context, r Record) error {
	if err := f.step(ctx, "begin"); err != nil {
		return err
	}
	f.record = r
	return nil
}

func (f *fixture) Save(ctx context.Context, r Record) error {
	if err := f.step(ctx, "save:"+string(r.Stage)); err != nil {
		return err
	}
	f.record = r
	return nil
}

func (f *fixture) Ownership(ctx context.Context) (Record, error) {
	if err := f.step(ctx, "ownership"); err != nil {
		return Record{}, err
	}
	if f.prior == nil {
		return Record{}, os.ErrNotExist
	}
	return *f.prior, nil
}

func (f *fixture) Load(ctx context.Context, id string) (Record, []byte, error) {
	if err := f.step(ctx, "load"); err != nil {
		return Record{}, nil, err
	}
	return f.record, append([]byte(nil), f.candidate...), nil
}

func (f *fixture) StageCandidate(ctx context.Context, r Record, candidate []byte) error {
	if err := f.step(ctx, "stage"); err != nil {
		return err
	}
	f.candidate = append([]byte(nil), candidate...)
	return nil
}

func (f *fixture) Publish(ctx context.Context, r Record, candidate []byte, prior *Record) error {
	if err := f.step(ctx, "publish"); err != nil {
		return err
	}
	if f.record.Stage != Publishing || r.KeytabSHA256 == "" ||
		prior != nil && prior.Generation != r.Generation-1 && prior.Generation != r.Generation {
		return errors.New("unvalidated publication")
	}
	f.published = append([]byte(nil), candidate...)
	r.Stage = Published
	f.prior = &r
	return nil
}

func TestLifecycleCreate(t *testing.T) {
	f, o := newFixture(t)
	result, err := (Lifecycle{Remote: f, Store: f}).Run(t.Context(), f.plan, o)
	if err != nil || result.Status != "published" || result.KVNO != 1 || result.ServiceAction != "none" ||
		result.Replication != "selected_dc_only" || len(f.published) == 0 || f.record.Stage != Published {
		t.Fatalf("create failed: %+v %v, %v", result, err, f.events)
	}
	want := "preflight,begin,save:creating,create,save:created,save:password_changing,password," +
		"save:password_changed,derive,stage,validate,read,save:candidate_validated,save:publishing,publish,save:published"
	if strings.Join(f.events, ",") != want {
		t.Fatalf("unexpected lifecycle: %v", f.events)
	}
	for _, b := range f.observedKey {
		if b != 0 {
			t.Fatal("generated secret was not cleared")
		}
	}
	encoded, err := json.Marshal(f.record)
	if err != nil || strings.Contains(string(encoded), "DO-NOT-LOG") || strings.Contains(string(encoded), "KeyValue") ||
		strings.Contains(string(encoded), "password\"") {
		t.Fatal("journal contains sensitive data", err)
	}
}

func TestLifecycleEveryFailureBoundary(t *testing.T) {
	for _, name := range []string{
		"preflight", "begin", "save:creating", "create", "save:created",
		"save:password_changing", "password", "save:password_changed", "derive", "stage", "validate",
		"read", "save:candidate_validated", "save:publishing", "publish", "save:published",
	} {
		t.Run(name, func(t *testing.T) {
			f, o := newFixture(t)
			f.failAt = name
			result, err := (Lifecycle{Remote: f, Store: f}).Run(t.Context(), f.plan, o)
			if err == nil || result.Status == "published" || strings.Contains(err.Error(), "DO-NOT-LOG") {
				t.Fatalf("failure hidden/leaked: %+v %v", result, err)
			}
			if name == "publish" || name == "save:published" || name == "create" || name == "read" {
				if !errors.Is(err, ErrRecoveryRequired) || f.compensations != 0 {
					t.Fatal("ambiguous state did not require recovery", err)
				}
				var failure *Failure
				if !errors.As(err, &failure) || failure.Stage == RecoveryRequired {
					t.Fatal("recovery state masked the original failed stage", err)
				}
			}
			for _, b := range f.observedKey {
				if b != 0 {
					t.Fatal("failed operation retained generated secret")
				}
			}
		})
	}
}

func TestCompensationCannotDeleteChangedOrUnconfirmedObject(t *testing.T) {
	for _, kind := range []string{"changed", "delete refused", "ambiguous create", "ambiguous password", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			f, o := newFixture(t)
			f.failAt = "validate"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch kind {
			case "changed":
				f.changeOnRead = true
			case "delete refused":
				f.deleteErr = errors.New("atomic conditional deletion unsupported")
			case "ambiguous create":
				f.failAt, f.ambiguous = "create", true
			case "ambiguous password":
				f.failAt, f.ambiguous = "password", true
			case "cancelled":
				f.cancel = cancel
			}
			result, err := (Lifecycle{Remote: f, Store: f}).Run(ctx, f.plan, o)
			if kind == "cancelled" {
				if err == nil || result.Stage != Compensated || f.compensations != 1 ||
					f.deadline <= 0 || f.deadline > 30*time.Second {
					t.Fatal("independent bounded compensation failed", result, err)
				}
			} else if !errors.Is(err, ErrRecoveryRequired) || f.compensations != 0 || f.object == nil {
				t.Fatal("unsafe compensation", result, err)
			}
		})
	}
}

func TestRotationNeverRollsBackRemotePassword(t *testing.T) {
	for _, failure := range []string{"", "password", "derive", "validate", "publish"} {
		t.Run(failure, func(t *testing.T) {
			f, o := newFixture(t)
			l := Lifecycle{Remote: f, Store: f}
			if _, err := l.Run(t.Context(), f.plan, o); err != nil {
				t.Fatal(err)
			}
			before := append([]byte(nil), f.published...)
			o.Rotate, o.AcknowledgeAccountChange = true, true
			o.AccountGUID, o.AccountSID = f.object.GUID, f.object.SID
			p, err := BuildPlan(o, "WINDOWSHOST")
			if err != nil {
				t.Fatal(err)
			}
			f.failAt = failure
			f.events = nil
			result, err := l.Run(t.Context(), p, o)
			if failure == "" {
				if err != nil || result.KVNO != 2 || f.record.Generation != 2 {
					t.Fatal("rotation failed", result, err)
				}
			} else {
				if !errors.Is(err, ErrRecoveryRequired) || f.compensations != 0 ||
					string(before) != string(f.published) {
					t.Fatal("rotation reverted password/deleted object/overwrote prior inputs", result, err)
				}
			}
		})
	}
}

func TestResumeOnlyValidatesAndPublishesProvenCandidate(t *testing.T) {
	for _, kind := range []string{"valid", "lost", "changed", "wrong domain", "ownership unreadable", "hash", "published"} {
		t.Run(kind, func(t *testing.T) {
			f, o := newFixture(t)
			f.failAt = "publish"
			l := Lifecycle{Remote: f, Store: f}
			if _, err := l.Run(t.Context(), f.plan, o); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("fixture did not reach recovery", err)
			}
			o.Account, o.OU, o.Keytab = "", "", ""
			o.Resume = f.record.OperationID
			p, err := BuildPlan(o, "WINDOWSHOST")
			if err != nil {
				t.Fatal(err)
			}
			f.failAt, f.events = "", nil
			switch kind {
			case "lost":
				clear(f.candidate)
			case "changed":
				f.object.USN = "999"
			case "wrong domain":
				o.Domain, o.Server = "elsewhere.example.com", "dc.elsewhere.example.com"
				p, err = BuildPlan(o, "WINDOWSHOST")
				if err != nil {
					t.Fatal(err)
				}
			case "ownership unreadable":
				f.failAt = "ownership"
			case "hash":
				f.record.KeytabSHA256 = strings.Repeat("a", 64)
			case "published":
				f.record.Stage = Published
				published := f.record
				f.prior = &published
			}
			result, err := l.Resume(t.Context(), p, o.Resume)
			if kind == "valid" || kind == "published" {
				if err != nil || result.Status != "published" {
					t.Fatal("valid recovery failed", result, err)
				}
			} else if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("unproven recovery accepted", result, err)
			}
			for _, event := range f.events {
				if event == "create" || event == "password" || event == "delete" {
					t.Fatal("resume attempted remote mutation", f.events)
				}
			}
		})
	}
}

func TestDuplicateAndUnprovenOwnershipNeverWrite(t *testing.T) {
	for _, kind := range []string{"duplicate", "wrong guid", "wrong sid", "changed", "unowned", "host alias"} {
		t.Run(kind, func(t *testing.T) {
			f, o := newFixture(t)
			l := Lifecycle{Remote: f, Store: f}
			if _, err := l.Run(t.Context(), f.plan, o); err != nil {
				t.Fatal(err)
			}
			if kind != "duplicate" {
				o.AdoptExisting, o.AcknowledgeAccountChange = true, true
				o.AccountGUID, o.AccountSID = f.object.GUID, f.object.SID
			}
			switch kind {
			case "wrong guid":
				o.AccountGUID = f.host.GUID
			case "wrong sid":
				o.AccountSID = f.host.SID
			case "changed":
				f.object.USN = "102"
			case "unowned":
				f.prior = nil
			case "host alias":
				f.object.SID = f.host.SID
				o.AccountSID = f.host.SID
			}
			p, err := BuildPlan(o, "WINDOWSHOST")
			if err != nil {
				t.Fatal(err)
			}
			f.events = nil
			if _, err := l.Run(t.Context(), p, o); err == nil {
				t.Fatal("unproven account accepted")
			}
			for _, event := range f.events {
				if event == "begin" || event == "create" || event == "password" || event == "delete" {
					t.Fatal("unproven account mutated", f.events)
				}
			}
		})
	}
}

func TestCandidateRejectsOtherPrincipalsVersionsAndWeakKeys(t *testing.T) {
	f, o := newFixture(t)
	if _, err := (Lifecycle{Remote: f, Store: f}).Run(t.Context(), f.plan, o); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"principal", "kvno", "RC4", "DES", "size", "duplicate", "empty", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			k := keytab.New()
			if err := k.Unmarshal(f.candidate); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "principal":
				k.Entries[0].Principal.Components = []string{"HOST$"}
			case "kvno":
				k.Entries[0].KVNO++
			case "RC4":
				k.Entries[0].Key.KeyType = 23
			case "DES":
				k.Entries[0].Key.KeyType = 3
			case "size":
				k.Entries[0].Key.KeyValue = make([]byte, 16)
			case "duplicate":
				k.Entries = append(k.Entries, k.Entries[0])
			}
			data, err := k.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if kind == "empty" {
				data = nil
			}
			if kind == "oversize" {
				data = make([]byte, 65537)
			}
			if validateCandidate(f.plan, *f.object, data) == nil {
				t.Fatal("unsafe keytab accepted")
			}
		})
	}
}
