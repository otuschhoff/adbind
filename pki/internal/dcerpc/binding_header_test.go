package dcerpc

import (
	"context"
	"testing"

	"github.com/otuschhoff/adbind/pki/internal/midl/uuid"
	"github.com/otuschhoff/adbind/pki/internal/ndr"
)

func TestProtocolSequenceAndStringBinding(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		seq  ProtocolSequence
		want string
	}{
		{ProtocolSequenceIPTCP, "ncacn_ip_tcp"},
		{ProtocolSequenceNamedPipe, "ncacn_np"},
		{ProtocolSequenceHTTP, "ncacn_http"},
		{ProtocolSequenceLRPC, "ncacnlrpc"},
		{ProtocolSequenceUnix, "ncacn_hyperv"},
		{ProtocolSequence(99), "unknown"},
	} {
		if got := tc.seq.String(); got != tc.want {
			t.Errorf("ProtocolSequence(%d).String() = %q, want %q", tc.seq, got, tc.want)
		}
		if tc.want != "unknown" && ProtocolSequenceFromString(tc.want) != tc.seq {
			t.Errorf("ProtocolSequenceFromString(%q) = %d, want %d", tc.want, ProtocolSequenceFromString(tc.want), tc.seq)
		}
	}

	obj := uuid.MustParse("d99e6e73-fc88-11d0-b498-00a0c90312f3")
	sb := StringBinding{
		ObjectUUID:       obj,
		ProtocolSequence: ProtocolSequenceIPTCP,
		NetworkAddress:   "ca01.corp.example.com",
		Endpoint:         "49152",
	}
	if !sb.Complete() {
		t.Fatal("expected StringBinding with endpoint to be complete")
	}
	if got := sb.String(); got != "d99e6e73-fc88-11d0-b498-00a0c90312f3@ncacn_ip_tcp:ca01.corp.example.com[49152]" {
		t.Fatalf("String() = %q", got)
	}
	if got := sb.URL().String(); got != "tcp://ca01.corp.example.com:49152/object/d99e6e73-fc88-11d0-b498-00a0c90312f3" {
		t.Fatalf("URL() = %q", got)
	}
	if !sb.MatchTarget("HOST/CA01.CORP.EXAMPLE.COM") || sb.MatchTarget("other.example.com") {
		t.Fatal("MatchTarget returned unexpected result")
	}

	pipeSB := StringBinding{
		ProtocolSequence: ProtocolSequenceNamedPipe,
		ComputerName:     "\\\\CA01",
		Endpoint:         "\\pipe\\cert",
	}
	if got := pipeSB.ShareName(); got != "\\\\CA01\\IPC$" {
		t.Fatalf("ShareName() = %q, want \\\\CA01\\IPC$", got)
	}
	if got := pipeSB.NamedPipe(); got != "cert" {
		t.Fatalf("NamedPipe() = %q, want cert", got)
	}
}

func TestParseSyntaxID(t *testing.T) {
	t.Parallel()

	syn, err := ParseSyntaxID("d99e6e73-fc88-11d0-b498-00a0c90312f3/v1.2")
	if err != nil {
		t.Fatalf("ParseSyntaxID: %v", err)
	}
	if syn.IfUUID.String() != "d99e6e73-fc88-11d0-b498-00a0c90312f3" || syn.IfVersionMajor != 1 || syn.IfVersionMinor != 2 {
		t.Fatalf("unexpected SyntaxID: %+v", syn)
	}

	if _, err := ParseSyntaxID("not-a-uuid/v1.0"); err == nil {
		t.Fatal("expected error for invalid UUID")
	}
	if _, err := ParseSyntaxID("d99e6e73-fc88-11d0-b498-00a0c90312f3/vbad.0"); err == nil {
		t.Fatal("expected error for invalid major version")
	}
}

func TestHeaderRoundTripAndFlags(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	obj := uuid.MustParse("d99e6e73-fc88-11d0-b498-00a0c90312f3")
	if FlagObjectUUID(nil) != 0 || FlagObjectUUID(obj) != PacketFlagObjectUUID {
		t.Fatal("FlagObjectUUID mismatch")
	}

	in := Header{
		RPCVersion:      5,
		RPCVersionMinor: 0,
		PacketType:      PacketTypeBindAck,
		PacketFlags:     PacketFlagFirstFrag | PacketFlagLastFrag | PacketFlagSupportHeaderSign,
		PacketDRep:      ndr.DefaultDataRepresentation,
		FragLength:      128,
		AuthLength:      28,
		CallID:          42,
	}
	if in.PacketType.String() != "bind_ack" {
		t.Fatalf("PacketType.String() = %q", in.PacketType.String())
	}
	if got := in.PacketFlags.String(); got != "first|last|support_header_sign_or_cancel" {
		t.Fatalf("PacketFlags.String() = %q", got)
	}

	raw := make([]byte, HeaderSize)
	w := ndr.NDR20(raw, in.PacketDRep)
	if err := in.WriteTo(ctx, w); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}

	var out Header
	r := ndr.NDR20(raw, in.PacketDRep)
	if err := out.ReadFrom(ctx, r); err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if out != in {
		t.Fatalf("Header roundtrip mismatch: got %+v, want %+v", out, in)
	}
}

func TestVerificationTrailerRoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	syn := &SyntaxID{
		IfUUID:         uuid.MustParse("d99e6e73-fc88-11d0-b498-00a0c90312f3"),
		IfVersionMajor: 0,
		IfVersionMinor: 0,
	}
	in := VerificationTrailer{
		Commands: []*VerificationCommand{
			{Command: VerifyBitMaskSupportHeaderSign, Required: true},
			{Command: &VerifyHeader2{
				PacketType: PacketTypeRequest,
				PacketDRep: ndr.DefaultDataRepresentation,
				CallID:     7,
				ContextID:  1,
				OpNum:      3,
			}},
			{Command: &VerifyPresentation{
				InterfaceID:    syn,
				TransferSyntax: TransferNDRSyntaxV2_0,
			}},
		},
	}

	raw := make([]byte, in.Size())
	w := ndr.NDR20(raw, ndr.DefaultDataRepresentation)
	if err := in.WriteTo(ctx, w); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}

	var out VerificationTrailer
	r := ndr.NDR20(raw, ndr.DefaultDataRepresentation)
	if err := out.ReadFrom(ctx, r); err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if len(out.Commands) != len(in.Commands) {
		t.Fatalf("decoded %d commands, want %d", len(out.Commands), len(in.Commands))
	}
	if bm, ok := out.Commands[0].Command.(VerifyBitMask); !ok || bm != VerifyBitMaskSupportHeaderSign || !out.Commands[0].Required {
		t.Fatalf("unexpected bitmask command: %+v", out.Commands[0])
	}
	if h2, ok := out.Commands[1].Command.(*VerifyHeader2); !ok || h2.CallID != 7 || h2.OpNum != 3 {
		t.Fatalf("unexpected header2 command: %+v", out.Commands[1])
	}
}

func TestOptionHelpers(t *testing.T) {
	t.Parallel()

	obj := uuid.MustParse("d99e6e73-fc88-11d0-b498-00a0c90312f3")
	opts := []Option{WithObjectUUID(obj)}
	gotUUID, ok := HasObjectUUID(opts)
	if !ok || gotUUID.String() != obj.String() {
		t.Fatalf("HasObjectUUID([]Option) = (%v, %t), want (%v, true)", gotUUID, ok, obj)
	}

	callOpts := []CallOption{WithObjectUUID(nil)}
	gotZero, ok := HasObjectUUID(callOpts)
	if !ok || gotZero == nil {
		t.Fatalf("HasObjectUUID([]CallOption) = (%v, %t), want non-nil zero UUID", gotZero, ok)
	}

	o := &option{Security: &Security{TargetName: "host/ca01.corp.example.com"}}
	if got := o.TargetBinding(); got != "ca01.corp.example.com" {
		t.Fatalf("TargetBinding() = %q, want ca01.corp.example.com", got)
	}

	syn := &SyntaxID{IfUUID: obj, IfVersionMajor: 1}
	WithAbstractSyntax(syn)(o)
	WithAbstractSyntax(syn)(o) // duplicate must be ignored
	if len(o.AbstractSyntaxes) != 1 {
		t.Fatalf("len(AbstractSyntaxes) = %d, want 1", len(o.AbstractSyntaxes))
	}
}
