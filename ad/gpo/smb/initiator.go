package smb

import (
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"sync"

	krbclient "github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

const smbSessionKeyLen = 16

// rawKerberosInitiator adapts a caller-supplied *gokrb5/v9/client.Client to
// go-smb2.fork's smb2.Initiator interface using SPNEGO-framed DCE-style
// 3-leg Kerberos authentication (matching Windows SMB2 SessionSetup).
type rawKerberosInitiator struct {
	mu     sync.Mutex
	ctx    context.Context
	client *krbclient.Client
	spn    string
	spnego *spnego.SPNEGO
}

func newRawKerberosInitiator(ctx context.Context, cl *krbclient.Client, targetSPN string) *rawKerberosInitiator {
	if ctx == nil {
		ctx = context.Background()
	}
	return &rawKerberosInitiator{
		ctx:    ctx,
		client: cl,
		spn:    targetSPN,
	}
}

func (i *rawKerberosInitiator) OID() asn1.ObjectIdentifier {
	return gssapi.OIDSPNEGO.OID()
}

func (i *rawKerberosInitiator) InitSecContext() ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.client == nil {
		return nil, errors.New("smb: kerberos client is nil")
	}
	if i.spn == "" {
		return nil, errors.New("smb: kerberos target SPN is empty")
	}
	opts := spnego.KRB5TokenAPREQOptions{
		SPNEGOFramedDCE: true,
		GSSAPIFlags: []int{
			gssapi.ContextFlagMutual,
			gssapi.ContextFlagInteg,
			gssapi.ContextFlagReplay,
			gssapi.ContextFlagSequence,
			gssapi.ContextFlagDCEStyle,
		},
	}
	s := spnego.NewInitiatorWithOptions(i.client, i.spn, opts)
	tok, err := s.InitSecContextContext(i.ctx)
	if err != nil {
		return nil, fmt.Errorf("smb: init kerberos context for %s: %w", i.spn, err)
	}
	raw, err := tok.Marshal()
	if err != nil {
		return nil, fmt.Errorf("smb: marshal SPNEGO initial token: %w", err)
	}
	i.spnego = s
	return raw, nil
}

func (i *rawKerberosInitiator) AcceptSecContext(input []byte) ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.spnego == nil {
		return nil, errors.New("smb: kerberos context not initialized")
	}
	var token spnego.SPNEGOToken
	if err := token.Unmarshal(input); err != nil {
		return nil, fmt.Errorf("smb: unmarshal SPNEGO response: %w", err)
	}
	ok, _, status := i.spnego.ContinueSecContext(&token)
	if !ok && status.Code != gssapi.StatusContinueNeeded {
		return nil, fmt.Errorf("smb: continue kerberos context: %w", status)
	}
	if resp := i.spnego.ResponseToken(); resp != nil {
		raw, err := resp.Marshal()
		if err != nil {
			return nil, fmt.Errorf("smb: marshal SPNEGO response token: %w", err)
		}
		return raw, nil
	}
	return nil, nil
}

func (i *rawKerberosInitiator) Sum(payload []byte) []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.spnego == nil {
		return nil
	}
	secCtx := i.spnego.SecurityContext()
	if secCtx == nil {
		return nil
	}
	mic, err := secCtx.GetMIC(payload)
	if err != nil {
		return nil
	}
	return mic
}

func (i *rawKerberosInitiator) SessionKey() []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.spnego == nil {
		return nil
	}
	key, ok := i.spnego.SessionKey()
	if !ok || len(key.KeyValue) == 0 {
		return nil
	}
	out := make([]byte, smbSessionKeyLen)
	copy(out, key.KeyValue)
	return out
}
