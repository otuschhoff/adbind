package krb5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	krb5gssapi "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

type sealedWireDialer struct{ address string }

func (d sealedWireDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.address)
}

func wireResult(id int64, code byte, token []byte, tag ber.Tag, cookie []byte) []byte {
	message := ber.NewSequence("LDAP")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "ID"))
	response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "response")
	response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "code"))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "DN"))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
	if token != nil {
		data := ber.Encode(ber.ClassContext, ber.TypePrimitive, 7, nil, "credentials")
		data.Data.Write(token)
		response.AppendChild(data)
	}
	message.AppendChild(response)
	if cookie != nil {
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
		paging := ldap.NewControlPaging(1)
		paging.SetCookie(cookie)
		controls.AppendChild(paging.Encode())
		message.AppendChild(controls)
	}
	encoded := message.Bytes()
	// AD emits fixed-width BER lengths, including on small replies.
	width := 2
	if encoded[1]&128 != 0 {
		width += int(encoded[1] & 127)
	}
	length := len(encoded) - width
	if length < 0 || uint64(length) > uint64(^uint32(0)) {
		panic("encoded message length does not fit in BER length")
	}
	header := make([]byte, 0, 6+len(encoded)-width)
	header = append(header, 0x30, 0x84, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(header[2:], uint32(length))
	return append(header, encoded[width:]...)
}

func sealedFixtureFrame(encoded []byte) ([]byte, error) {
	n := len(encoded)
	if n > 1<<20 {
		return nil, fmt.Errorf("sealed test frame exceeds 1 MiB: %d bytes", n)
	}
	frame := make([]byte, 4+n)
	binary.BigEndian.PutUint32(frame, uint32(n))
	copy(frame[4:], encoded)
	return frame, nil
}

type serverSealedReader struct {
	raw     net.Conn
	context *krb5gssapi.SecurityContext
	pending []byte
	records int
}

func (r *serverSealedReader) Read(p []byte) (int, error) {
	if len(r.pending) == 0 {
		plaintext, err := r.readRecord()
		if err != nil {
			return 0, err
		}
		r.pending = plaintext
		r.records++
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (r *serverSealedReader) readRecord() ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r.raw, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length <= 60 || length > 128 {
		return nil, fmt.Errorf("client exceeded negotiated send record limit: %d", length)
	}
	token := make([]byte, length)
	if _, err := io.ReadFull(r.raw, token); err != nil {
		return nil, err
	}
	plaintext, confidential, err := r.context.Unwrap(token)
	if err != nil || !confidential {
		return nil, fmt.Errorf("client did not seal: %w", err)
	}
	return plaintext, nil
}

func TestGSSAPISealedLDAPSearchPagingAndReuse(t *testing.T) {
	value, clientErr := client.NewWithKeytab("machine$", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	cache := NewMemoryClientCache()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := cache.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	lease, _, err := cache.Acquire(t.Context(), "sealed", func(context.Context) (*client.Client, error) {
		return value, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Release)
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{42}, 32)}
	ticket := messages.Ticket{TktVNO: 5, Realm: "EXAMPLE.TEST", SName: types.PrincipalName{NameType: 2, NameString: []string{"ldap", "dc.example.test"}}, EncPart: types.EncryptedData{EType: 18, KVNO: 263, Cipher: []byte{1, 2, 3}}}
	adapter := newLeasedGSSAPIClient(lease, ticket, key)
	defer func() { _ = adapter.DeleteSecContext() }()
	cache.Clear()
	if lease.Released() || value.Credentials().UserName() == "" {
		t.Fatal("retiring the generation destroyed its leased GSSAPI setup client")
	}
	if err := adapter.RequireConfidentiality(); err != nil {
		t.Fatal(err)
	}
	listener, setupErr := net.Listen("tcp4", "127.0.0.1:0")
	if setupErr != nil {
		t.Fatal(setupErr)
	}
	defer closeProxyFixture(t, listener)
	serverDone := make(chan error, 1)
	var captured bytes.Buffer
	var captureMu sync.Mutex
	go func() {
		raw, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		acceptErr = func() error {
			if deadlineErr := raw.SetDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
				return deadlineErr
			}
			request, readPacketErr := ber.ReadPacket(raw)
			if readPacketErr != nil {
				return readPacketErr
			}
			var ap spnego.KRB5Token
			if unmarshalErr := ap.Unmarshal(request.Children[1].Children[2].Children[1].Data.Bytes()); unmarshalErr != nil {
				return unmarshalErr
			}
			if decryptAuthenticatorErr := ap.APReq.DecryptAuthenticator(key); decryptAuthenticatorErr != nil {
				return decryptAuthenticatorErr
			}
			auth := ap.APReq.Authenticator
			if len(auth.Cksum.Checksum) < 24 || binary.LittleEndian.Uint32(auth.Cksum.Checksum[20:24])&uint32(krb5gssapi.ContextFlagConf) == 0 {
				return fmt.Errorf("AP-REQ did not request confidentiality")
			}
			subkey := types.EncryptionKey{KeyType: 17, KeyValue: bytes.Repeat([]byte{21}, 16)}
			reply, readPacketErr := messages.NewAPRepFromAuthenticator(auth, key, subkey, 23)
			if readPacketErr != nil {
				return readPacketErr
			}
			replyToken := spnego.NewKRB5TokenAPREP(reply, false)
			token, readPacketErr := replyToken.Marshal()
			if readPacketErr != nil {
				return readPacketErr
			}
			if _, writeErr := raw.Write(wireResult(1, 14, token, ldap.ApplicationBindResponse, nil)); writeErr != nil {
				return writeErr
			}
			if _, readBindRequestErr := ber.ReadPacket(raw); readBindRequestErr != nil {
				return readBindRequestErr
			}
			offer := testSASLOffer(t, subkey, 5, 23, []byte{7, 0, 0, 128}, 12)
			if _, writeOfferErr := raw.Write(wireResult(2, 14, offer, ldap.ApplicationBindResponse, nil)); writeOfferErr != nil {
				return writeOfferErr
			}
			selection, readPacketErr := ber.ReadPacket(raw)
			if readPacketErr != nil {
				return readPacketErr
			}
			var selected krb5gssapi.WrapToken
			if unmarshalSelectionErr := selected.Unmarshal(selection.Children[1].Children[2].Children[1].Data.Bytes(), false); unmarshalSelectionErr != nil || !bytes.Equal(selected.Payload, []byte{4, 16, 0, 0}) {
				return fmt.Errorf("invalid confidentiality selection: %w", unmarshalSelectionErr)
			}
			if auth.SeqNumber < 0 {
				return fmt.Errorf("invalid initiator sequence number: %d", auth.SeqNumber)
			}
			context, readPacketErr := krb5gssapi.NewSecurityContext(subkey, false, 24, uint64(auth.SeqNumber)+1, true)
			if readPacketErr != nil {
				return readPacketErr
			}
			if _, writeBindResultErr := raw.Write(wireResult(3, 0, nil, ldap.ApplicationBindResponse, nil)); writeBindResultErr != nil {
				return writeBindResultErr
			}
			reader := &serverSealedReader{raw: raw, context: context}
			for count := range 7 {
				request, readSealedRequestErr := ber.ReadPacket(reader)
				if readSealedRequestErr != nil {
					return readSealedRequestErr
				}
				cookie := []byte{}
				if count == 0 {
					cookie = []byte("page-two")
				}
				if len(request.Children) == 0 {
					return errors.New("sealed LDAP request has no message ID")
				}
				messageID, ok := request.Children[0].Value.(int64)
				if !ok {
					return errors.New("sealed LDAP request message ID is not an integer")
				}
				done := wireResult(messageID, 0, nil, ldap.ApplicationSearchResultDone, cookie)
				// Split LDAP BER across sealed records and fragment record headers.
				for _, part := range [][]byte{done[:3], done[3:]} {
					encoded, wrapErr := context.Wrap(part, true)
					if wrapErr != nil {
						return wrapErr
					}
					frame, frameErr := sealedFixtureFrame(encoded)
					if frameErr != nil {
						return frameErr
					}
					captureMu.Lock()
					captured.Write(frame)
					captureMu.Unlock()
					for _, fragment := range [][]byte{frame[:1], frame[1:4], frame[4:]} {
						if _, err := raw.Write(fragment); err != nil {
							return err
						}
					}
				}
			}
			if reader.records < 14 {
				return fmt.Errorf("large requests did not split into negotiated records")
			}
			return nil
		}()
		serverDone <- errors.Join(acceptErr, raw.Close())
	}()
	conn, _, setupErr := ldaptransport.DialSealed(context.Background(), "ldap://dc.example.test:389", nil, sealedWireDialer{listener.Addr().String()}, nil, ldaptransport.SealedBind{Client: adapter, SPN: "ldap/dc.example.test@EXAMPLE.TEST"})
	if setupErr != nil {
		t.Fatal(setupErr)
	}
	defer closeProxyFixture(t, conn)
	drain, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := cache.Close(drain); err != nil || !lease.Released() || value.Credentials().UserName() != "" {
		t.Fatalf("sealed connection retained the retired setup client: %v", err)
	}
	request := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 2, false, "(cn="+string(bytes.Repeat([]byte("private-marker-"), 30))+")", []string{"cn"}, nil)
	if _, err := conn.SearchWithPaging(request, 1); err != nil {
		t.Fatal("sealed paging", err)
	}
	var workers sync.WaitGroup
	for range 5 {
		workers.Go(func() {
			if _, err := conn.Search(request); err != nil {
				t.Error("sealed concurrent reuse", err)
			}
		})
	}
	workers.Wait()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	captureMu.Lock()
	defer captureMu.Unlock()
	if bytes.Contains(captured.Bytes(), []byte("page-two")) {
		t.Fatal("paging cookie was visible on sealed wire")
	}
	if closeErr := conn.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !adapter.Deleted() {
		t.Fatal("LDAP close did not dispose the sealed context")
	}
}
