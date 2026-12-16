package kerberos

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"

	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/internal/testkdc"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestSoftwareProfileBudgetThroughASAndTGS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner, peer := passwordFixture(t)
		owner.options.KDCProvider = KDCProviderFunc(func(ctx context.Context, _ string) ([]string, error) {
			timer := time.NewTimer(6 * time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
				return []string{"dc.example.test:88"}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		ctx := operationbudget.With(t.Context(), 30*time.Second)
		lease, err := owner.Acquire(ctx)
		if err != nil {
			t.Fatalf("AS exchange under long profile: %v", err)
		}
		defer lease.Release()
		if peer.requests.Load() != 2 {
			t.Fatalf("AS requests = %d, want 2", peer.requests.Load())
		}
		ticket, err := lease.ServiceTicket(ctx, "ldap/dc.example.test")
		if err != nil || ticket.Service != "ldap/dc.example.test" || peer.requests.Load() != 3 {
			t.Fatalf("TGS exchange under long profile: ticket = %v, error = %v, requests = %d", ticket.Service, err, peer.requests.Load())
		}
		short, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if _, err := lease.ServiceTicket(short, "ldap/other.example.test"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("earlier caller deadline lost: %v", err)
		}
		if peer.requests.Load() != 3 {
			t.Fatal("canceled provider reached the private peer")
		}
	})
}

func passwordFixture(t *testing.T) (*Credentials, *fixture) {
	t.Helper()
	const password = "synthetic password"
	const salt = "EXAMPLE.TESTcustom-ad-user-salt"
	info, err := asn1.Marshal(types.ETypeInfo2{{EType: 18, Salt: salt}})
	if err != nil {
		t.Fatal(err)
	}
	hints := types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}}
	methods, err := asn1.Marshal(hints)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := crypto.GetKeyFromPassword([]byte(password), types.NewPrincipalName(1, "alice"), "EXAMPLE.TEST", 18, hints)
	if err != nil {
		t.Fatal(err)
	}
	peer := &fixture{t: t, key: key}
	peer.reply = func(body []byte, clientKey, serviceKey types.EncryptionKey) ([]byte, error) {
		if body[0] != 0x6a {
			return testkdc.Reply(body, clientKey, serviceKey, time.Hour)
		}
		var request messages.ASReq
		if err := request.Unmarshal(body); err != nil {
			return nil, err
		}
		code := errorcode.KDC_ERR_PREAUTH_REQUIRED
		for _, pa := range request.PAData {
			if pa.PADataType != patype.PA_ENC_TIMESTAMP {
				continue
			}
			var encrypted types.EncryptedData
			if _, err := asn1.Unmarshal(pa.PADataValue, &encrypted); err != nil {
				return nil, err
			}
			plain, err := crypto.DecryptEncPart(encrypted, clientKey, keyusage.AS_REQ_PA_ENC_TIMESTAMP)
			clear(plain)
			if err != nil {
				code = errorcode.KDC_ERR_PREAUTH_FAILED
				break
			}
			replyBody, err := testkdc.Reply(body, clientKey, serviceKey, time.Hour)
			if err != nil {
				return nil, err
			}
			var reply messages.ASRep
			if err := reply.Unmarshal(replyBody); err != nil {
				return nil, err
			}
			reply.PAData = hints
			return reply.Marshal()
		}
		reply := messages.NewKRBError(request.ReqBody.SName, request.ReqBody.Realm, code, "synthetic preauthentication")
		reply.EData = methods
		return reply.Marshal()
	}
	owner := sourceOwner(t, Options{
		Source: SourcePassword, Password: password, Principal: "alice@EXAMPLE.TEST",
		DialContext: peer.dial, KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{"dc.example.test:88"}, nil
		}),
	})
	t.Cleanup(peer.workers.Wait)
	return owner, peer
}

func TestPasswordTGTPreauthenticationAndSharedTickets(t *testing.T) {
	owner, peer := passwordFixture(t)
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	identity, err := lease.Identity()
	if err != nil || identity != (Identity{Source: SourcePassword, Principal: "alice@EXAMPLE.TEST", Realm: "EXAMPLE.TEST"}) {
		t.Fatal(identity, err)
	}
	if peer.requests.Load() != 2 {
		t.Fatal("password login did not perform challenge and encrypted preauthentication", peer.requests.Load())
	}
	ticket, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test")
	if err != nil || ticket.Service != "ldap/dc.example.test" || !ticket.Expires.After(time.Now()) {
		t.Fatal(ticket, err)
	}
	security, err := lease.NewSecurityContext(t.Context(), "ldap/dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	token, more, err := security.InitSecContext("ldap/dc.example.test", nil)
	clear(token)
	if cleanup := security.DeleteSecContext(); err != nil || cleanup != nil || !more {
		t.Fatal("password-backed LDAP security context failed", err, cleanup)
	}
	before := peer.requests.Load()
	again, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	again.Release()
	if _, ticketErr := lease.ServiceTicket(t.Context(), "ldap/dc.example.test"); ticketErr != nil || peer.requests.Load() != before {
		t.Fatal("password TGT or service ticket was not reused", ticketErr)
	}
	lease.Release()
	owner.cache.Clear()
	fresh, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal("password TGT could not be reacquired", err)
	}
	fresh.Release()
	if peer.requests.Load() != before+2 || !owner.SourceStatus().Pinned {
		t.Fatal("reacquisition lost pinned password source", owner.SourceStatus())
	}
	if err := owner.Close(t.Context()); err != nil || owner.options.Password != "" {
		t.Fatal("password reference retained after Close", err)
	}
}

func TestPasswordFailureCancellationAndRedactedDiagnostics(t *testing.T) {
	valid, peer := passwordFixture(t)
	options := valid.options
	options.Password = "synthetic wrong password"
	owner := sourceOwner(t, options)
	if lease, err := owner.Acquire(t.Context()); lease != nil || !errors.Is(err, ErrAuthentication) || strings.Contains(err.Error(), options.Password) {
		t.Fatal("password rejection or redaction failed", err)
	}
	if owner.SourceStatus().Pinned {
		t.Fatal("rejected password source pinned")
	}
	before := peer.requests.Load()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := owner.Acquire(ctx); !errors.Is(err, context.Canceled) || peer.requests.Load() != before {
		t.Fatal("canceled password acquisition performed KDC work", err)
	}
	for _, attempt := range owner.SourceStatus().Attempts {
		if attempt.Cause != nil && strings.Contains(attempt.Cause.Error(), options.Password) {
			t.Fatal("password leaked in source diagnostics")
		}
	}
}

func TestPasswordSourceValidationAndOptIn(t *testing.T) {
	provider := KDCProviderFunc(func(context.Context, string) ([]string, error) {
		t.Fatal("constructor performed KDC I/O")
		return nil, nil
	})
	base := Options{Source: SourcePassword, Password: "synthetic", Principal: "alice@EXAMPLE.TEST", KDCProvider: provider}
	for _, edit := range []func(*Options){
		func(options *Options) { options.Password = "" },
		func(options *Options) { options.Principal = "" },
		func(options *Options) { options.KDCProvider = nil },
		func(options *Options) { options.Realm = "OTHER.TEST" },
		func(options *Options) { options.SourceMethods = []Source{SourcePassword, SourcePassword} },
	} {
		options := base
		edit(&options)
		if _, err := New(options); err == nil {
			t.Fatal("invalid password options accepted")
		}
	}
	for _, methods := range [][]Source{nil, {}, {SourceKeytab}} {
		options := base
		options.Source, options.SourceMethods = SourceAuto, methods
		owner := sourceOwner(t, options)
		if owner.options.Password != "" {
			t.Fatal("automatic sources retained an unenabled password")
		}
	}
	base.SourceMethods = []Source{}
	owner := sourceOwner(t, base)
	if _, err := owner.Acquire(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("password source bypassed explicit empty allowlist", err)
	}
	base.Source, base.SourceMethods = SourceAuto, []Source{SourcePassword}
	owner = sourceOwner(t, base)
	if owner.options.Password == "" {
		t.Fatal("explicit password allowlist was ignored")
	}
}

func TestPasswordInFlightCancellationAndTransportFailure(t *testing.T) {
	owner, peer := passwordFixture(t)
	entered := make(chan struct{})
	peer.before = func(ctx context.Context, _ []byte) {
		close(entered)
		<-ctx.Done()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		lease, err := owner.Acquire(ctx)
		if lease != nil {
			lease.Release()
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("password acquisition did not reach the KDC")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("password cancellation lost its cause", err)
		}
	case <-time.After(time.Second):
		t.Fatal("password acquisition ignored cancellation")
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal("password worker did not drain", err)
	}

	cause := errors.New("synthetic KDC discovery failure")
	failed := sourceOwner(t, Options{
		Source: SourcePassword, Password: "synthetic", Principal: "alice@EXAMPLE.TEST",
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) { return nil, cause }),
	})
	if lease, err := failed.Acquire(t.Context()); lease != nil || !errors.Is(err, cause) || errors.Is(err, ErrAuthentication) {
		t.Fatal("KDC failure became an authentication rejection", err)
	}
}
