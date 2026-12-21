package windowsplatform

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// ExplicitGrant is an unconditional allow ACE's mask and inheritance flags.
type ExplicitGrant struct {
	Mask  windows.ACCESS_MASK
	Flags uint8
}

type allowACE struct {
	sid string
	ExplicitGrant
}

// ExplicitAllowGrants reads a DACL as a set keyed by canonical SID. It rejects
// null DACLs, non-allow ACEs, and duplicate trustees.
func ExplicitAllowGrants(acl *windows.ACL) (map[string]ExplicitGrant, error) {
	entries, err := readAllowACEs(acl)
	if err != nil {
		return nil, err
	}
	grants := make(map[string]ExplicitGrant, len(entries))
	for _, entry := range entries {
		if _, exists := grants[entry.sid]; exists {
			return nil, errors.New("DACL contains a duplicate trustee")
		}
		grants[entry.sid] = entry.ExplicitGrant
	}
	return grants, nil
}

func readAllowACEs(acl *windows.ACL) ([]allowACE, error) {
	if acl == nil {
		return nil, errors.New("an explicit DACL is required")
	}
	// Serialize only the DACL. Windows formats the variable-length trustee SIDs
	// in ACE order, without requiring us to cast or walk inline native memory.
	daclSD, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, fmt.Errorf("create DACL descriptor: %w", err)
	}
	if err := daclSD.SetDACL(acl, true, false); err != nil {
		return nil, fmt.Errorf("set DACL for serialization: %w", err)
	}
	text, ok := strings.CutPrefix(daclSD.String(), "D:")
	if !ok {
		return nil, errors.New("cannot serialize DACL")
	}
	grants := make([]allowACE, 0, acl.AceCount)
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, fmt.Errorf("read DACL ACE: %w", err)
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return nil, errors.New("DACL contains an unexpected ACE type")
		}
		trustee, rest, err := takeAllowTrustee(text)
		if err != nil {
			return nil, err
		}
		text = rest
		const allowACEPrefixBytes = 8 // ACE_HEADER and access mask, before the SID.
		if int(ace.Header.AceSize) != allowACEPrefixBytes+trustee.Len() {
			return nil, errors.New("DACL contains an unexpected ACE size")
		}
		grants = append(grants, allowACE{
			sid:           trustee.String(),
			ExplicitGrant: ExplicitGrant{Mask: ace.Mask, Flags: ace.Header.AceFlags},
		})
	}
	if text != "" {
		return nil, errors.New("serialized DACL has more entries than the native DACL")
	}
	return grants, nil
}

func takeAllowTrustee(text string) (*windows.SID, string, error) {
	entry, ok := strings.CutPrefix(text, "(")
	if !ok {
		return nil, "", errors.New("serialized DACL is missing an ACE")
	}
	entry, rest, ok := strings.Cut(entry, ")")
	if !ok {
		return nil, "", errors.New("serialized DACL contains an unexpected ACE")
	}
	var fields [6]string
	count := 0
	for part := range strings.SplitSeq(entry, ";") {
		if count >= len(fields) {
			return nil, "", errors.New("serialized DACL contains an unexpected ACE")
		}
		fields[count] = part
		count++
	}
	if count != len(fields) || fields[0] != "A" || fields[3] != "" || fields[4] != "" {
		return nil, "", errors.New("serialized DACL contains an unexpected ACE")
	}
	sid, err := windows.StringToSid(fields[5])
	if err != nil || !sid.IsValid() {
		return nil, "", errors.Join(errors.New("DACL contains an invalid trustee SID"), err)
	}
	return sid, rest, nil
}
