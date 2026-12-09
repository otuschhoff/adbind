package ldaptest

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestMachineKDCRejectsEmptyRequest(t *testing.T) {
	if _, err := machineKDCReply(nil, types.EncryptionKey{}, types.EncryptionKey{}); err == nil {
		t.Fatal("empty synthetic KDC request accepted")
	}
}

func TestMachineKDCServesBothTransports(t *testing.T) {
	clientKey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{7}, 32)}
	serviceKey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}
	address := machineKDC(t, clientKey, serviceKey)
	for _, transport := range []string{"tcp", "udp"} {
		t.Run(transport, func(t *testing.T) {
			request, err := messages.NewASReqForTGT("EXAMPLE.TEST", krbconfig.New(),
				types.PrincipalName{NameType: 1, NameString: []string{"MACHINE$"}})
			if err != nil {
				t.Fatal(err)
			}

			body, err := request.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout(transport, address, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := conn.Close(); err != nil {
					t.Error(err)
				}
			}()
			if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var header [4]byte
			packet := body
			if transport == "tcp" {
				length, err := syntheticRecordLength(len(body))
				if err != nil {
					t.Fatal(err)
				}
				binary.BigEndian.PutUint32(header[:], length)
				packet = append(header[:], body...)
			}
			if n, err := conn.Write(packet); err != nil || n != len(packet) {
				t.Fatal("KDC request publication", n, err)
			}
			var response []byte
			if transport == "tcp" {
				response = readTCPKDCResponse(t, conn)
			} else {
				response = make([]byte, 65535)
				n, err := conn.Read(response)
				if err != nil {
					t.Fatal("synthetic KDC must answer UDP without relying on ICMP or TCP fallback", err)
				}

				response = response[:n]
			}
			var reply messages.ASRep
			if err := reply.Unmarshal(response); err != nil {
				t.Fatal(err)
			}
			if err := reply.DecryptEncPartWithKey(clientKey); err != nil {
				t.Fatal(err)
			}
			if reply.DecryptedEncPart.Nonce != request.ReqBody.Nonce {
				t.Fatal("synthetic KDC did not bind its reply to the request")
			}
		})
	}
}

func readTCPKDCResponse(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		t.Fatal(err)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > 1<<20 {
		t.Fatal("invalid KDC response length", size)
	}
	response := make([]byte, size)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatal(err)
	}
	return response
}
