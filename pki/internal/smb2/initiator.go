package smb2

import (
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/otuschhoff/adbind/pki/internal/spn"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

// KerberosInitiator creates an SMB2 SPNEGO/Kerberos initiator backed by
// otuschhoff/gokrb5/v9.
func KerberosInitiator(cl *client.Client, spn string, opts ...spnego.KRB5TokenAPREQOptions) *Initiator {
	var apOpts spnego.KRB5TokenAPREQOptions
	if len(opts) > 0 {
		apOpts = opts[0]
	}
	return &Initiator{
		client: cl,
		spn:    spn,
		opts:   apOpts,
	}
}

const smb2SessionKeyLen = 16

type Initiator struct {
	mu     sync.Mutex
	ctx    context.Context
	client *client.Client
	spn    string
	opts   spnego.KRB5TokenAPREQOptions
	spnego *spnego.SPNEGO
}

func (i *Initiator) setContext(ctx context.Context) {
	i.mu.Lock()
	i.ctx = ctx
	i.mu.Unlock()
}

func (i *Initiator) InitSecContext() ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.client == nil {
		return nil, errors.New("smb2: kerberos client is nil")
	}
	if i.spn == "" {
		return nil, errors.New("smb2: kerberos target SPN is empty")
	}

	// go-smb2.fork always performs a 2-round-trip (3-leg) SMB2 SessionSetup
	// expecting STATUS_MORE_PROCESSING_REQUIRED on the first response. Request
	// SPNEGO-framed DCE-style Kerberos so Windows responds with leg 2 instead
	// of completing in a single round-trip.
	opts := i.opts
	opts.SPNEGOFramedDCE = true
	opts.GSSAPIFlags = appendUniqueFlags(
		opts.GSSAPIFlags,
		gssapi.ContextFlagMutual,
		gssapi.ContextFlagInteg,
		gssapi.ContextFlagReplay,
		gssapi.ContextFlagSequence,
		gssapi.ContextFlagDCEStyle,
	)

	ctx := i.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	spnCtx, tok, resolvedSPN, err := spn.InitSPNEGO(ctx, i.client, i.spn, opts)
	if err != nil {
		return nil, fmt.Errorf("smb2: init kerberos context: %w", err)
	}
	i.spnego = spnCtx
	i.spn = resolvedSPN
	return tok.Marshal()
}

func (i *Initiator) AcceptSecContext(b []byte) ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.spnego == nil {
		return nil, errors.New("smb2: kerberos context not initialized")
	}

	var in spnego.SPNEGOToken
	if err := in.Unmarshal(b); err != nil {
		return nil, fmt.Errorf("smb2: unmarshal SPNEGO response: %w", err)
	}

	ok, _, status := i.spnego.ContinueSecContext(&in)
	if !ok && status.Code != gssapi.StatusContinueNeeded {
		return nil, fmt.Errorf("smb2: continue kerberos context: %w", status)
	}

	if resp := i.spnego.ResponseToken(); resp != nil {
		return resp.Marshal()
	}
	return nil, nil
}

func (i *Initiator) OID() asn1.ObjectIdentifier {
	return gssapi.OIDSPNEGO.OID()
}

func (i *Initiator) Sum(b []byte) []byte {
	i.mu.Lock()
	sp := i.spnego
	i.mu.Unlock()
	if sp == nil {
		return nil
	}
	secCtx := sp.SecurityContext()
	if secCtx == nil {
		return nil
	}
	mic, err := secCtx.GetMIC(b)
	if err != nil {
		return nil
	}
	return mic
}

func (i *Initiator) SessionKey() []byte {
	i.mu.Lock()
	sp := i.spnego
	i.mu.Unlock()
	if sp == nil {
		return nil
	}
	key, ok := sp.SessionKey()
	if !ok {
		return nil
	}
	raw := key.KeyValue
	if len(raw) > smb2SessionKeyLen {
		raw = raw[:smb2SessionKeyLen]
	}
	return slices.Clone(raw)
}

func appendUniqueFlags(existing []int, add ...int) []int {
	out := slices.Clone(existing)
	for _, f := range add {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}
