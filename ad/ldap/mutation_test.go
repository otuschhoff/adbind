package ldap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/testldap"
	"github.com/otuschhoff/adbind/ad/observe"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

func mutationFixtureRequest(operation MutationOperation) MutationRequest {
	request := MutationRequest{Operation: operation, DN: "CN=synthetic,DC=example,DC=test"}
	switch operation {
	case MutationAdd:
		request.Attributes = []Attribute{{Name: "jpegPhoto", Values: [][]byte{{0, 0xff, 0x80, 'x'}, {}}}}
	case MutationModify:
		request.Changes = []MutationChange{
			{Operation: MutationAddValues, Attribute: Attribute{Name: "jpegPhoto", Values: [][]byte{{0, 0xff, 0x80, 'x'}}}},
			{Operation: MutationDeleteValues, Attribute: Attribute{Name: "description"}},
			{Operation: MutationReplaceValues, Attribute: Attribute{Name: "displayName", Values: [][]byte{{}}}},
		}
	case MutationDelete:
		// Delete has no attribute or change payload.
	case MutationModifyDN:
		request.NewRDN = "CN=renamed"
		request.DeleteOldRDN = true
	}
	request.Controls = []MutationControl{
		{OID: "1.2.3", Critical: true, Value: []byte{0, 0xff, 0x80}},
		{OID: "1.2.4", Critical: true},
		{OID: "1.2.5", Value: []byte{}},
	}
	return request
}

func mutationFixtureReply(id int64, tag ber.Tag, code int64, controls *ber.Packet) []byte {
	return testldap.Message(id, mutationFixtureResult(tag, code), controls)
}

func mutationFixtureResult(tag ber.Tag, code int64) *ber.Packet {
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
	return result
}

type mutationCountingDialer struct {
	Dialer
	calls  atomic.Int32
	before func()
	wrap   func(net.Conn) net.Conn
}

func (dialer *mutationCountingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer.calls.Add(1)
	if dialer.before != nil {
		dialer.before()
	}
	raw, err := dialer.Dialer.DialContext(ctx, network, address)
	if err == nil && dialer.wrap != nil {
		raw = dialer.wrap(raw)
	}
	return raw, err
}

func TestMutationTLSExactOwnedRequestsAndSessionReuse(t *testing.T) {
	for _, operation := range []MutationOperation{MutationAdd, MutationModify, MutationDelete} {
		t.Run(map[MutationOperation]string{MutationAdd: "add", MutationModify: "modify", MutationDelete: "delete"}[operation], func(t *testing.T) {
			request := mutationFixtureRequest(operation)
			original := mutationFixtureRequest(operation)
			var calls atomic.Int32
			client, peer := fixtureClient(t, func(packet *ber.Packet) ([][]byte, error) {
				calls.Add(1)
				op := packet.Children[1]
				wantTag := map[MutationOperation]ber.Tag{MutationAdd: ldapwire.ApplicationAddRequest, MutationModify: ldapwire.ApplicationModifyRequest, MutationDelete: ldapwire.ApplicationDelRequest}[operation]
				if op.Tag != wantTag {
					t.Errorf("operation tag = %d, want %d", op.Tag, wantTag)
				}
				assertMutationRequestPayload(t, op, original)
				if len(packet.Children) != 3 || len(packet.Children[2].Children) != len(original.Controls) {
					t.Fatal("control count changed")
				}
				for index, control := range original.Controls {
					got := packet.Children[2].Children[index]
					want := ownedMutationControl{value: control}.Encode().Bytes()
					if !bytes.Equal(got.Bytes(), want) {
						t.Errorf("control %d changed: %x != %x", index, got.Bytes(), want)
					}
				}
				id, err := testldap.RequestID(packet)
				return [][]byte{mutationFixtureReply(id, wantTag+1, 0, nil)}, err
			}, func(options *Options) { options.EnableMutations = true })
			dialer := &mutationCountingDialer{Dialer: peer, before: func() {
				request.DN = "CN=changed"
				request.Controls[0].Value[0] = 99
				request.Controls[1].OID = "8.8"
				switch operation {
				case MutationAdd:
					request.Attributes[0].Name = "changed"
					request.Attributes[0].Values[0][0] = 99
					request.Attributes[0].Values = nil
				case MutationModify:
					request.Changes[0].Operation = MutationDeleteValues
					request.Changes[0].Attribute.Values[0][0] = 99
					request.Changes[0].Attribute.Name = "changed"
				case MutationDelete:
					// The shared DN and control mutations above cover delete.
				case MutationModifyDN:
					request.NewRDN = "CN=mutated"
				}
			}}
			client.options.Dialer = dialer
			result, err := client.Mutate(t.Context(), request)
			if err != nil || result != (MutationResult{Outcome: MutationApplied}) {
				t.Fatal("owned mutation failed", result, err)
			}
			if result, err = client.Mutate(t.Context(), original); err != nil || result.Outcome != MutationApplied {
				t.Fatal("session reuse failed", result, err)
			}
			if calls.Load() != 2 || dialer.calls.Load() != 1 {
				t.Fatal("mutation replay or unnecessary dial", calls.Load(), dialer.calls.Load())
			}
		})
	}
}

func assertMutationRequestPayload(t *testing.T, packet *ber.Packet, request MutationRequest) {
	t.Helper()
	if request.Operation == MutationDelete {
		if !bytes.Equal(packet.Data.Bytes(), []byte(request.DN)) {
			t.Error("delete DN changed")
		}
		return
	}
	if len(packet.Children) != 2 {
		t.Errorf("operation payload has %d fields, want 2", len(packet.Children))
		return
	}
	if packet.Children[0].Value != request.DN {
		t.Error("DN changed")
	}
	payload := packet.Children[1].Children
	if request.Operation == MutationAdd {
		if len(payload) != len(request.Attributes) {
			t.Error("add attribute count changed")
			return
		}
		for index, attr := range payload {
			assertMutationAttribute(t, attr, request.Attributes[index])
		}
		return
	}
	assertMutationChanges(t, payload, request.Changes)
}

func assertMutationChanges(t *testing.T, changes []*ber.Packet, want []MutationChange) {
	t.Helper()
	if len(changes) != len(want) {
		t.Error("modify change count changed")
		return
	}
	for index, change := range changes {
		if len(change.Children) != 2 {
			t.Errorf("modify change %d has %d fields, want 2", index, len(change.Children))
			continue
		}
		if change.Children[0].Value != int64(want[index].Operation) {
			t.Error("modify operation changed")
		}
		assertMutationAttribute(t, change.Children[1], want[index].Attribute)
	}
}

func assertMutationAttribute(t *testing.T, packet *ber.Packet, attribute Attribute) {
	t.Helper()
	if len(packet.Children) != 2 || packet.Children[0].Value != attribute.Name || len(packet.Children[1].Children) != len(attribute.Values) {
		t.Error("attribute shape changed")
		return
	}
	for index, value := range attribute.Values {
		if !bytes.Equal(packet.Children[1].Children[index].Data.Bytes(), value) {
			t.Errorf("binary value %d changed", index)
		}
	}
}

func TestMutationValidationNoDial(t *testing.T) {
	valid := mutationFixtureRequest(MutationAdd)
	cases := []struct {
		name   string
		change func(*MutationRequest)
	}{
		{"operation", func(r *MutationRequest) { r.Operation = 99 }},
		{"empty-dn", func(r *MutationRequest) { r.DN = "" }},
		{"invalid-dn", func(r *MutationRequest) { r.DN = "=" }},
		{"nul-dn", func(r *MutationRequest) { r.DN = "CN=x\x00" }},
		{"utf8-dn", func(r *MutationRequest) { r.DN = "CN=\xff" }},
		{"long-dn", func(r *MutationRequest) { r.DN = "CN=" + strings.Repeat("x", 4094) }},
		{"empty-add", func(r *MutationRequest) { r.Attributes = nil }},
		{"empty-values", func(r *MutationRequest) { r.Attributes[0].Values = nil }},
		{"attribute-name", func(r *MutationRequest) { r.Attributes[0].Name = "bad name" }},
		{"long-attribute", func(r *MutationRequest) { r.Attributes[0].Name = strings.Repeat("a", 257) }},
		{"duplicate-attribute", func(r *MutationRequest) {
			r.Attributes = append(r.Attributes, Attribute{Name: "JPEGPHOTO", Values: [][]byte{{1}}})
		}},
		{"oid", func(r *MutationRequest) { r.Controls[0].OID = "bad" }},
		{"oid-leading-zero-first", func(r *MutationRequest) { r.Controls[0].OID = "01.2" }},
		{"oid-leading-zero-later", func(r *MutationRequest) { r.Controls[0].OID = "1.02" }},
		{"numeric-attribute-leading-zero-first", func(r *MutationRequest) { r.Attributes[0].Name = "01.2" }},
		{"numeric-attribute-leading-zero-later", func(r *MutationRequest) { r.Attributes[0].Name = "1.02" }},
		{"long-oid", func(r *MutationRequest) { r.Controls[0].OID = "1." + strings.Repeat("1", 127) }},
		{"paging", func(r *MutationRequest) { r.Controls[0].OID = ldapwire.ControlTypePaging }},
		{"duplicate-control", func(r *MutationRequest) { r.Controls[1].OID = r.Controls[0].OID }},
		{"mixed-add", func(r *MutationRequest) { r.Changes = []MutationChange{{}} }},
		{"empty-modify", func(r *MutationRequest) { r.Operation = MutationModify; r.Attributes = nil }},
		{"mixed-modify", func(r *MutationRequest) { r.Operation = MutationModify; r.Changes = []MutationChange{{}} }},
		{"invalid-change", func(r *MutationRequest) { *r = mutationFixtureRequest(MutationModify); r.Changes[0].Operation = 99 }},
		{"empty-modify-add-values", func(r *MutationRequest) {
			*r = mutationFixtureRequest(MutationModify)
			r.Changes[0].Attribute.Values = nil
		}},
		{"mixed-delete", func(r *MutationRequest) { r.Operation = MutationDelete }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := mutationFixtureRequest(MutationAdd)
			tc.change(&request)
			client, peer := fixtureClient(t, func(*ber.Packet) ([][]byte, error) { t.Error("invalid request reached peer"); return nil, nil },
				func(options *Options) { options.EnableMutations = true })
			dialer := &mutationCountingDialer{Dialer: peer}
			client.options.Dialer = dialer
			result, err := client.Mutate(t.Context(), request)
			if !errors.Is(err, ErrInvalidMutation) || result.Outcome != MutationNotSent || dialer.calls.Load() != 0 {
				t.Fatal("local validation performed I/O", result, err, dialer.calls.Load())
			}
		})
	}
	client, peer := fixtureClient(t, nil, nil)
	dialer := &mutationCountingDialer{Dialer: peer}
	client.options.Dialer = dialer
	if result, err := client.Mutate(t.Context(), valid); result.Outcome != MutationNotSent || !errors.Is(err, ErrMutationDisabled) || dialer.calls.Load() != 0 {
		t.Fatal("disabled write performed I/O", result, err)
	}
}

func TestMutationExactPreparationCapacity(t *testing.T) {
	for _, kind := range []string{"bytes", "attributes", "changes", "values", "controls"} {
		t.Run(kind, func(t *testing.T) {
			profile := DefaultReadProfile()
			request := MutationRequest{Operation: MutationAdd, DN: "CN=x", Attributes: []Attribute{{Name: "a", Values: [][]byte{{1}}}}}
			switch kind {
			case "bytes":
				profile.MaxFrameBytes = len(request.DN) + 64 + len("a") + 32 + 16 + 1
			case "attributes":
				profile.MaxAttributes = 1
			case "changes":
				request.Operation, request.Attributes = MutationModify, nil
				request.Changes = []MutationChange{{Operation: MutationReplaceValues, Attribute: Attribute{Name: "a"}}}
				profile.MaxAttributes = 1
			case "values":
				profile.MaxValues = 1
			case "controls":
				request.Controls = []MutationControl{{OID: "1.2", Value: []byte{}}}
				profile.MaxAttributes = 1
			}
			if _, err := prepareMutation(request, profile); err != nil {
				t.Fatal("exact limit rejected", err)
			}
			switch kind {
			case "bytes":
				profile.MaxFrameBytes--
			case "attributes":
				request.Attributes = append(request.Attributes, Attribute{Name: "b", Values: [][]byte{{1}}})
			case "changes":
				request.Changes = append(request.Changes, request.Changes[0])
			case "values":
				request.Attributes[0].Values = append(request.Attributes[0].Values, []byte{2})
			case "controls":
				request.Controls = append(request.Controls, MutationControl{OID: "1.3"})
			}
			if _, err := prepareMutation(request, profile); !errors.Is(err, ErrMutationCapacity) {
				t.Fatal("one beyond limit accepted", err)
			}
		})
	}
	// Aggregate value limits must not reset at attribute/change boundaries.
	for _, operation := range []MutationOperation{MutationAdd, MutationModify} {
		request := mutationFixtureRequest(operation)
		profile := DefaultReadProfile()
		profile.MaxValues = 1
		if _, err := prepareMutation(request, profile); !errors.Is(err, ErrMutationCapacity) {
			t.Fatal("aggregate value capacity ignored", operation, err)
		}
	}
}

func TestMutationTLSReplyFailuresNeverReplay(t *testing.T) {
	for _, operation := range []MutationOperation{MutationAdd, MutationModify, MutationDelete} {
		for _, scenario := range []string{"denied", "referral-code", "referral-body", "wrong-id", "wrong-operation", "malformed", "disconnect", "cancel", "deadline", "pre-cancel"} {
			t.Run(map[MutationOperation]string{MutationAdd: "add", MutationModify: "modify", MutationDelete: "delete"}[operation]+"/"+scenario, func(t *testing.T) {
				var requests atomic.Int32
				started := make(chan struct{}, 1)
				client, peer := fixtureClient(t, func(packet *ber.Packet) ([][]byte, error) {
					requests.Add(1)
					started <- struct{}{}
					id, err := testldap.RequestID(packet)
					if err != nil {
						return nil, err
					}
					tag, code := packet.Children[1].Tag+1, int64(0)
					switch scenario {
					case "denied":
						code = ldapwire.LDAPResultInsufficientAccessRights
					case "referral-code":
						code = ldapwire.LDAPResultReferral
					case "wrong-id":
						id++
					case "wrong-operation":
						tag = ldapwire.ApplicationBindResponse
					case "malformed":
						return [][]byte{{0x30, 3, 2, 1, 1}}, nil
					case "disconnect":
						return nil, context.Canceled
					case "cancel", "deadline":
						return nil, nil
					case "referral-body":
						result := mutationFixtureResult(tag, ldapwire.LDAPResultReferral)
						referral := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "referral")
						referral.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldaps://foreign.example.test", "uri"))
						result.AppendChild(referral)
						return [][]byte{testldap.Message(id, result, nil)}, nil
					}
					return [][]byte{mutationFixtureReply(id, tag, code, nil)}, nil
				}, func(options *Options) { options.EnableMutations = true })
				dialer := &mutationCountingDialer{Dialer: peer}
				client.options.Dialer = dialer
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if scenario == "pre-cancel" {
					cancel()
				}
				type answer struct {
					result MutationResult
					err    error
				}
				done := make(chan answer, 1)
				go func() {
					result, err := client.Mutate(ctx, mutationFixtureRequest(operation))
					done <- answer{result, err}
				}()
				if scenario == "cancel" {
					select {
					case <-started:
						cancel()
					case <-ctx.Done():
						t.Fatal("request never sent")
					}
				}
				got := <-done
				wantOutcome, wantRequests, wantDials := MutationUnknown, int32(1), int32(1)
				if scenario == "denied" || scenario == "referral-code" || scenario == "referral-body" {
					wantOutcome = MutationRejected
				}
				if scenario == "pre-cancel" {
					wantOutcome, wantRequests, wantDials = MutationNotSent, 0, 0
				}
				if got.err == nil || got.result.Outcome != wantOutcome || requests.Load() != wantRequests || dialer.calls.Load() != wantDials {
					t.Fatal("reply failure replayed or lost outcome", got, requests.Load(), dialer.calls.Load())
				}
				if wantOutcome == MutationUnknown && !errors.Is(got.err, ErrMutationOutcomeUnknown) {
					t.Fatal("unknown outcome lost reconciliation requirement", got.err)
				}
				if scenario == "denied" && (!ldapwire.IsErrorWithCode(got.err, ldapwire.LDAPResultInsufficientAccessRights) || got.result.ResultCode != ldapwire.LDAPResultInsufficientAccessRights) {
					t.Fatal("denial result lost", got)
				}
				if (scenario == "cancel" || scenario == "pre-cancel") && !errors.Is(got.err, context.Canceled) {
					t.Fatal("cancellation cause lost", got.err)
				}
				if scenario == "deadline" && !errors.Is(got.err, context.DeadlineExceeded) {
					t.Fatal("deadline cause lost", got.err)
				}
				if (scenario == "referral-code" || scenario == "referral-body") && !errors.Is(got.err, ErrReferralRejected) {
					t.Fatal("referral rejection cause lost", got.err)
				}
			})
		}
	}
}

type mutationFailPhysicalConn struct {
	net.Conn
	armed atomic.Bool
	mode  string
	bytes atomic.Int32
}

func (connection *mutationFailPhysicalConn) Write(body []byte) (int, error) {
	if !connection.armed.Load() {
		return connection.Conn.Write(body)
	}
	defer func() {
		// Closing forces the synthetic disconnect; it must not replace the injected write error.
		_ = connection.Close()
	}()
	length := len(body)
	switch connection.mode {
	case "before":
		length = 0
	case "partial":
		length = 1
	}
	n := 0
	if length > 0 {
		var err error
		n, err = connection.Conn.Write(body[:length])
		if err != nil {
			return n, err
		}
	}
	connection.bytes.Add(int32(n))
	return n, io.ErrUnexpectedEOF
}

func TestMutationTLSPhysicalSendAccounting(t *testing.T) {
	for _, operation := range []MutationOperation{MutationAdd, MutationModify, MutationDelete} {
		for _, mode := range []string{"before", "partial", "after"} {
			t.Run(map[MutationOperation]string{MutationAdd: "add", MutationModify: "modify", MutationDelete: "delete"}[operation]+"/"+mode, func(t *testing.T) {
				var requests atomic.Int32
				received := make(chan struct{}, 1)
				client, peer := fixtureClient(t, func(*ber.Packet) ([][]byte, error) {
					requests.Add(1)
					received <- struct{}{}
					return nil, context.Canceled
				}, func(options *Options) { options.EnableMutations = true })
				var raw *mutationFailPhysicalConn
				dialer := &mutationCountingDialer{Dialer: peer, wrap: func(conn net.Conn) net.Conn {
					raw = &mutationFailPhysicalConn{Conn: conn, mode: mode}
					return raw
				}}
				client.options.Dialer = dialer
				if err := client.connect(t.Context()); err != nil {
					t.Fatal(err)
				}
				raw.armed.Store(true)
				result, err := client.Mutate(t.Context(), mutationFixtureRequest(operation))
				want := MutationUnknown
				if mode == "before" {
					want = MutationNotSent
				}
				if err == nil || result.Outcome != want || dialer.calls.Load() != 1 {
					t.Fatal("physical send attribution failed", result, err, dialer.calls.Load(), raw.bytes.Load())
				}
				if (raw.bytes.Load() > 0) != (want == MutationUnknown) || errors.Is(err, ErrMutationOutcomeUnknown) != (want == MutationUnknown) {
					t.Fatal("zero plaintext confused with zero physical transmission", result, err, raw.bytes.Load())
				}
				wantRequests := int32(0)
				if mode == "after" {
					wantRequests = 1
					select {
					case <-received:
					case <-time.After(time.Second):
						t.Fatal("complete physical TLS request did not reach peer")
					}
				}
				if requests.Load() != wantRequests || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatal("physical request count or typed failure cause lost", requests.Load(), err)
				}
			})
		}
	}
}

func TestMutationControlAbsentAndEmptyRemainDistinct(t *testing.T) {
	absent := ownedMutationControl{value: MutationControl{OID: "1.2", Critical: true}}.Encode()
	empty := ownedMutationControl{value: MutationControl{OID: "1.2", Critical: true, Value: []byte{}}}.Encode()
	if reflect.DeepEqual(absent.Bytes(), empty.Bytes()) || len(absent.Children) != 2 || len(empty.Children) != 3 {
		t.Fatal("critical nil and empty control values conflated")
	}
}

func TestMutationSnapshotCopiesEverySliceAndPreservesEmptyValues(t *testing.T) {
	for _, operation := range []MutationOperation{MutationAdd, MutationModify, MutationDelete} {
		request := mutationFixtureRequest(operation)
		want := mutationFixtureRequest(operation)
		got, err := request.Snapshot(ReadProfile{})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("snapshot changed request", got, err)
		}
		request.DN = "CN=changed"
		request.Controls[0].Value[0] = 42
		request.Controls[1].Critical = false
		request.Controls[2].Value = []byte{42}
		switch operation {
		case MutationAdd:
			request.Attributes[0].Name = "changed"
			request.Attributes[0].Values[0][0] = 42
			request.Attributes[0].Values[1] = []byte{42}
		case MutationModify:
			request.Changes[0].Operation = MutationDeleteValues
			request.Changes[0].Attribute.Values[0][0] = 42
			request.Changes[1].Attribute.Name = "changed"
			request.Changes[2].Attribute.Values[0] = []byte{42}
		case MutationDelete:
			// The shared DN and control mutations above cover delete.
		case MutationModifyDN:
			request.NewRDN = "CN=mutated"
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatal("snapshot aliases caller", got, want)
		}
		if got.Controls[1].Value != nil || got.Controls[2].Value == nil {
			t.Fatal("snapshot conflated absent and empty control values")
		}
		got.Controls[0].Value[1] = 11
		if request.Controls[0].Value[1] == 11 {
			t.Fatal("caller aliases snapshot")
		}
	}
}

func TestMutationExactStringAndAggregateBudgetBoundaries(t *testing.T) {
	for _, kind := range []string{"dn", "attribute-name", "control-oid", "controlled-bytes", "aggregate-values"} {
		t.Run(kind, func(t *testing.T) {
			profile := DefaultReadProfile()
			request := MutationRequest{Operation: MutationAdd, DN: "CN=x", Attributes: []Attribute{{Name: "a", Values: [][]byte{{}}}}}
			wantErr := ErrInvalidMutation
			switch kind {
			case "dn":
				request.DN = "CN=" + strings.Repeat("x", 4093)
			case "attribute-name":
				request.Attributes[0].Name = strings.Repeat("a", 256)
			case "control-oid":
				request.Controls = []MutationControl{{OID: "1." + strings.Repeat("1", 126)}}
			case "controlled-bytes":
				request.Controls = []MutationControl{{OID: "1.2", Critical: true, Value: []byte{0, 0xff}}}
				profile.MaxFrameBytes = len(request.DN) + 64 + 1 + 32 + 16 + len("1.2") + 32 + 2
				wantErr = ErrMutationCapacity
			case "aggregate-values":
				request.Attributes = append(request.Attributes, Attribute{Name: "b", Values: [][]byte{{}}})
				profile.MaxValues = 2
				wantErr = ErrMutationCapacity
			}

			if _, err := prepareMutation(request, profile); err != nil {
				t.Fatal("exact boundary rejected", err)
			}
			switch kind {
			case "dn":
				request.DN += "x"
			case "attribute-name":
				request.Attributes[0].Name += "a"
			case "control-oid":
				request.Controls[0].OID += "1"
			case "controlled-bytes":
				request.Controls[0].Value = append(request.Controls[0].Value, 0)
			case "aggregate-values":
				request.Attributes[1].Values = append(request.Attributes[1].Values, []byte{})
			}
			if _, err := prepareMutation(request, profile); !errors.Is(err, wantErr) {
				t.Fatal("one past boundary accepted or misclassified", err)
			}
		})
	}
}

func TestMutationLowValueBudgetAllowsExactCriticalResponseControlLimit(t *testing.T) {
	const limit = 128
	request := MutationRequest{Operation: MutationDelete, DN: "CN=x"}
	for index := range limit {
		request.Controls = append(request.Controls, MutationControl{
			OID: "1.2." + strconv.Itoa(index), Critical: true, Value: []byte{0, 0xff},
		})
	}
	var requests atomic.Int32
	client, peer := fixtureClient(t, func(packet *ber.Packet) ([][]byte, error) {
		requests.Add(1)
		id, err := testldap.RequestID(packet)
		if err != nil {
			return nil, err
		}
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
		for _, control := range request.Controls {
			controls.AppendChild(ownedMutationControl{value: control}.Encode())
		}
		if len(packet.Children) != 3 || len(packet.Children[2].Children) != limit {
			t.Error("exact request control count changed")
		}
		return [][]byte{mutationFixtureReply(id, ldapwire.ApplicationDelResponse, 0, controls)}, nil
	}, func(options *Options) {
		options.EnableMutations = true
		options.ReadProfile = ReadProfile{MaxValues: 1, MaxAttributes: limit}
		options.PageSize = 0
	})
	dialer := &mutationCountingDialer{Dialer: peer}
	client.options.Dialer = dialer
	result, err := client.Mutate(t.Context(), request)
	if err != nil || result.Outcome != MutationApplied || requests.Load() != 1 || dialer.calls.Load() != 1 {
		t.Fatal("critical response controls exceeded a value-only BER node budget", result, err, requests.Load(), dialer.calls.Load())
	}
	request.Controls = append(request.Controls, MutationControl{OID: "1.2.999", Critical: true, Value: []byte{}})
	result, err = client.Mutate(t.Context(), request)
	if !errors.Is(err, ErrMutationCapacity) || result.Outcome != MutationNotSent || requests.Load() != 1 || dialer.calls.Load() != 1 {
		t.Fatal("one beyond request control limit performed I/O", result, err, requests.Load(), dialer.calls.Load())
	}
}

func TestMutationNilAndAlreadyCanceledContextRefusedBeforeTraceOrDial(t *testing.T) {
	for _, kind := range []string{"nil", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			var traces atomic.Int32
			client, peer := fixtureClient(t, func(*ber.Packet) ([][]byte, error) {
				t.Error("invalid context reached peer")
				return nil, nil
			}, func(options *Options) {
				options.EnableMutations = true
				options.Hooks.Trace = func(_ context.Context, _ observe.TraceEvent) { traces.Add(1) }
			})
			dialer := &mutationCountingDialer{Dialer: peer}
			client.options.Dialer = dialer
			var ctx context.Context
			if kind == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(t.Context())
				cancel()
			}
			result, err := client.Mutate(ctx, mutationFixtureRequest(MutationAdd))
			if err == nil || result.Outcome != MutationNotSent || traces.Load() != 0 || dialer.calls.Load() != 0 {
				t.Fatal("invalid context reached trace or network", result, err, traces.Load(), dialer.calls.Load())
			}
			if kind == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatal("pre-cancellation cause lost", err)
			}
		})
	}
}

func TestMutationModifyDNWire(t *testing.T) {
	var seen atomic.Int32
	client, peer := fixtureClient(t, func(packet *ber.Packet) ([][]byte, error) {
		seen.Add(1)
		op := packet.Children[1]
		if op.Tag != ldapwire.ApplicationModifyDNRequest {
			t.Errorf("operation tag = %d, want ApplicationModifyDNRequest (%d)", op.Tag, ldapwire.ApplicationModifyDNRequest)
		}
		if len(op.Children) != 4 || op.Children[0].Data.String() != "CN=Old,OU=A,DC=example,DC=test" ||
			op.Children[1].Data.String() != "CN=New" || op.Children[3].Data.String() != "OU=B,DC=example,DC=test" {
			t.Errorf("unexpected ModifyDN payload children: %d", len(op.Children))
		}
		id, err := testldap.RequestID(packet)
		return [][]byte{mutationFixtureReply(id, ldapwire.ApplicationModifyDNResponse, 0, nil)}, err
	}, func(options *Options) { options.EnableMutations = true })
	client.options.Dialer = &mutationCountingDialer{Dialer: peer}

	req := MutationRequest{
		Operation:    MutationModifyDN,
		DN:           "CN=Old,OU=A,DC=example,DC=test",
		NewRDN:       "CN=New",
		DeleteOldRDN: true,
		NewSuperior:  "OU=B,DC=example,DC=test",
	}
	res, err := client.Mutate(t.Context(), req)
	if err != nil || res != (MutationResult{Outcome: MutationApplied}) || seen.Load() != 1 {
		t.Fatalf("ModifyDN wire = (%+v, %v, seen=%d)", res, err, seen.Load())
	}

	// Reject multi-RDN NewRDN before network I/O.
	bad := req
	bad.NewRDN = "CN=New,OU=Extra"
	if res, err := client.Mutate(t.Context(), bad); !errors.Is(err, ErrInvalidMutation) || res.Outcome != MutationNotSent || seen.Load() != 1 {
		t.Fatalf("multi-RDN NewRDN = (%+v, %v, seen=%d)", res, err, seen.Load())
	}

	// Reject stray ModifyDN fields on Add, Modify, and Delete before network I/O.
	for _, op := range []MutationOperation{MutationAdd, MutationModify, MutationDelete} {
		stray := mutationFixtureRequest(op)
		stray.NewRDN = "CN=Stray"
		if _, err := stray.Snapshot(DefaultReadProfile()); !errors.Is(err, ErrInvalidMutation) {
			t.Fatalf("op=%d with stray NewRDN err = %v, want ErrInvalidMutation", op, err)
		}
		stray = mutationFixtureRequest(op)
		stray.DeleteOldRDN = true
		if _, err := stray.Snapshot(DefaultReadProfile()); !errors.Is(err, ErrInvalidMutation) {
			t.Fatalf("op=%d with stray DeleteOldRDN err = %v, want ErrInvalidMutation", op, err)
		}
	}
}
