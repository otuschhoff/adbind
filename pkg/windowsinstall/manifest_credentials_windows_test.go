package windowsinstall

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
)

func TestNativeManifestCredentialOwnershipAndLegacyDecoder(t *testing.T) {
	identity := credentialbackend.Identity{Backend: credentialbackend.Keytab, Principal: "HOST$@EXAMPLE.TEST"}
	current := installation{
		Owner: owner, Name: "adbind-fixture", SID: "synthetic", Generation: 1,
		Files: map[string]string{}, Credentials: &identity,
	}
	body, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	var decoded installation
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decodeErr := decoder.Decode(&decoded); decodeErr != nil || decoded.Credentials == nil || *decoded.Credentials != identity {
		t.Fatal("native manifest lost credential ownership", decodeErr)
	}
	var legacy struct {
		Owner      string            `json:"owner"`
		Name       string            `json:"name"`
		SID        string            `json:"service_sid"`
		Generation uint64            `json:"generation"`
		Files      map[string]string `json:"files"`
		Command    string            `json:"command"`
	}
	oldDecoder := json.NewDecoder(bytes.NewReader(body))
	oldDecoder.DisallowUnknownFields()
	if decodeLegacyErr := oldDecoder.Decode(&legacy); decodeLegacyErr == nil {
		t.Fatal("pre-backend manifest decoder silently ignored credential ownership")
	}
	current.Credentials = nil
	body, err = json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(`"credentials"`)) {
		t.Fatal("legacy manifest fixture emitted new ownership")
	}
	decoded = installation{}
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.Credentials != nil ||
		validateStoredCredentials(decoded.Credentials) != nil {
		t.Fatal("legacy native keytab manifest was not preserved", err)
	}
}
