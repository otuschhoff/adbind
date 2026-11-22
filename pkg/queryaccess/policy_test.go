package queryaccess

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

func TestSensitivePoliciesDenyByDefaultAndIsolateFamilies(t *testing.T) {
	for _, family := range []Family{SSH, Sudo, InfoPipe} {
		t.Run(string(family), func(t *testing.T) {
			for _, list := range [][]uint32{nil, {}} {
				policy, err := NewPolicy(family, list)
				if err != nil {
					t.Fatal(err)
				}
				for _, uid := range []uint32{0, 1234, MaxUID, MaxUID + 1} {
					if err := policy.AuthorizeUID(uid); !errors.Is(err, fs.ErrPermission) {
						t.Fatal("empty allowlist granted access", uid, err)
					}
				}
			}
			uids := []uint32{1234, 0, MaxUID}
			policy, err := NewPolicy(family, uids)
			if err != nil {
				t.Fatal(err)
			}
			uids[0] = 4321
			for _, uid := range []uint32{1234, 0, MaxUID} {
				if authErr := policy.AuthorizeUID(uid); authErr != nil {
					t.Fatal("explicit caller denied or configuration aliased", uid, authErr)
				}
			}
			for _, uid := range []uint32{4321, MaxUID + 1} {
				if authErr := policy.AuthorizeUID(uid); !errors.Is(authErr, fs.ErrPermission) {
					t.Fatal("unlisted caller allowed", uid, authErr)
				}
			}
			other, err := NewPolicy(family, []uint32{4321})
			if err != nil {
				t.Fatal(err)
			}
			if err := other.AuthorizeUID(1234); !errors.Is(err, fs.ErrPermission) {
				t.Fatal("policy permissions leaked", err)
			}
			if err := other.AuthorizeUID(0); !errors.Is(err, fs.ErrPermission) {
				t.Fatal("nonempty allowlist implicitly allowed root", err)
			}
		})
	}
	for _, uid := range []uint32{0, 1234} {
		if err := (Policy{}).AuthorizeUID(uid); !errors.Is(err, fs.ErrPermission) {
			t.Fatal("zero policy must deny, including root", err)
		}
	}
}

func TestPublicPoliciesDoNotInheritSensitiveAllowlists(t *testing.T) {
	for _, family := range []Family{NSS, NSLCD, UserDB, Winbind} {
		policy, err := NewPolicy(family, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, uid := range []uint32{0, 1234, MaxUID} {
			if err := policy.AuthorizeUID(uid); err != nil {
				t.Fatal("public identity behavior changed", err)
			}
		}
		if err := policy.AuthorizeUID(MaxUID + 1); !errors.Is(err, fs.ErrPermission) {
			t.Fatal("invalid kernel UID allowed", err)
		}
		if _, err := NewPolicy(family, []uint32{1234}); err == nil {
			t.Fatal("sensitive allowlist used on public family")
		}
	}
}

func TestPolicyBoundsAndFamilyBinding(t *testing.T) {
	uids := make([]uint32, MaxAllowedUIDs+1)
	for index := range uids {
		uids[index] = uint32(index)
	}
	for name, family := range map[string]Family{"ssh": SSH, "sudo": Sudo, "infopipe": InfoPipe} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewPolicy(family, uids[:MaxAllowedUIDs]); err != nil {
				t.Fatal("exact capacity rejected", err)
			}
			for _, list := range [][]uint32{uids, {1, 1}, {MaxUID + 1}} {
				if _, err := NewPolicy(family, list); err == nil {
					t.Fatal("invalid policy accepted", list)
				}
			}
		})
	}
	if _, err := NewPolicy("future", nil); err == nil {
		t.Fatal("unknown family authorized")
	}
	for kind, family := range map[string]Family{"winbind": Winbind, "sssd-nss": NSS, "nslcd": NSLCD, "userdb": UserDB, "sssd-autofs": Autofs, "sssd-ssh": SSH, "sssd-sudo": Sudo} {
		t.Run(kind, func(t *testing.T) {
			policy, err := (Policy{}).ForEndpoint(kind)
			if err != nil || policy.Family() != family {
				t.Fatal("wrong default endpoint policy", policy, err)
			}
			public := family == NSS || family == NSLCD || family == UserDB || family == Winbind || family == Autofs
			if err := policy.AuthorizeUID(0); (err == nil) != public {
				t.Fatal("root implicitly allowed on sensitive endpoint", err)
			}
			for _, other := range []Family{NSS, NSLCD, UserDB, Winbind, Autofs, SSH, Sudo, InfoPipe} {
				assigned, err := NewPolicy(other, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := assigned.ForEndpoint(kind); (err == nil) != (other == family) {
					t.Fatal("cross-family policy accepted", fmt.Sprint(other, "/", family), err)
				}
			}
		})
	}
	for _, kind := range []string{"", "sssd-pam", "sssd-infopipe", "unknown"} {
		if _, err := (Policy{}).ForEndpoint(kind); err == nil {
			t.Fatal("unknown/socket-incompatible family accepted", kind)
		}
	}
}
