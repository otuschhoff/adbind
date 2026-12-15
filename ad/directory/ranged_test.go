package directory_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

func TestReadRangedValuesMultiPageAndEdgeCases(t *testing.T) {
	t.Parallel()

	guid := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	otherGUID := []byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	groupDN := "CN=BigGroup,OU=Groups,DC=example,DC=test"

	t.Run("absent attribute returns nil, nil", func(t *testing.T) {
		t.Parallel()
		entry := &adldap.Entry{DN: groupDN}
		noop := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			t.Fatal("searcher should not be called")
			return nil, nil
		})
		got, err := directory.ReadRangedValues(t.Context(), noop, entry, "member", directory.RangedOptions{})
		if err != nil || got != nil {
			t.Fatalf("absent attr = (%v, %v), want (nil, nil)", got, err)
		}
	})

	t.Run("unranged attribute returns directly without search", func(t *testing.T) {
		t.Parallel()
		entry := &adldap.Entry{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				enrollmentTextAttr("member", "CN=U1,DC=example,DC=test", "CN=U2,DC=example,DC=test"),
			},
		}
		noop := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			t.Fatal("searcher should not be called")
			return nil, nil
		})
		got, err := directory.ReadRangedValues(t.Context(), noop, entry, "member", directory.RangedOptions{})
		want := []string{"CN=U1,DC=example,DC=test", "CN=U2,DC=example,DC=test"}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("unranged = (%v, %v), want %v", got, err, want)
		}
	})

	t.Run("multi-page ranged retrieval with empty plain attr", func(t *testing.T) {
		t.Parallel()
		initial := &adldap.Entry{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				enrollmentAttr(schema.AttrObjectGUID, guid),
				{Name: "member"}, // AD often sends an empty plain attribute alongside the ranged one.
				enrollmentTextAttr("member;range=0-1", "CN=U0", "CN=U1"),
			},
		}
		var calls int
		searcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
			calls++
			if req.BaseDN != groupDN || req.Scope != ldap.ScopeBaseObject {
				t.Fatalf("unexpected request: base=%q scope=%d", req.BaseDN, req.Scope)
			}
			switch calls {
			case 1:
				if !reflect.DeepEqual(req.Attributes, []string{schema.AttrObjectGUID, "member;range=2-*"}) {
					t.Fatalf("page 1 attrs = %v", req.Attributes)
				}
				return []adldap.Entry{{
					DN: groupDN,
					Attributes: []adldap.Attribute{
						enrollmentAttr(schema.AttrObjectGUID, guid),
						enrollmentTextAttr("member;range=2-3", "CN=U2", "CN=U3"),
					},
				}}, nil
			case 2:
				if !reflect.DeepEqual(req.Attributes, []string{schema.AttrObjectGUID, "member;range=4-*"}) {
					t.Fatalf("page 2 attrs = %v", req.Attributes)
				}
				return []adldap.Entry{{
					DN: groupDN,
					Attributes: []adldap.Attribute{
						enrollmentAttr(schema.AttrObjectGUID, guid),
						enrollmentTextAttr("member;range=4-*", "CN=U4"),
					},
				}}, nil
			default:
				t.Fatalf("unexpected call %d", calls)
				return nil, nil
			}
		})

		got, err := directory.ReadRangedValues(t.Context(), searcher, initial, "member", directory.RangedOptions{})
		want := []string{"CN=U0", "CN=U1", "CN=U2", "CN=U3", "CN=U4"}
		if err != nil || !reflect.DeepEqual(got, want) || calls != 2 {
			t.Fatalf("multi-page = (%v, %v, calls=%d), want %v", got, err, calls, want)
		}
	})

	t.Run("objectGUID drift rejected", func(t *testing.T) {
		t.Parallel()
		initial := &adldap.Entry{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				enrollmentAttr(schema.AttrObjectGUID, guid),
				enrollmentTextAttr("member;range=0-1", "CN=U0", "CN=U1"),
			},
		}
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{{
				DN: groupDN,
				Attributes: []adldap.Attribute{
					enrollmentAttr(schema.AttrObjectGUID, otherGUID),
					enrollmentTextAttr("member;range=2-*", "CN=U2"),
				},
			}}, nil
		})
		if _, err := directory.ReadRangedValues(t.Context(), searcher, initial, "member", directory.RangedOptions{}); !errors.Is(err, directory.ErrRangedObjectDrift) {
			t.Fatalf("drift err = %v, want ErrRangedObjectDrift", err)
		}
	})

	t.Run("MaxPages and MaxValues caps enforced", func(t *testing.T) {
		t.Parallel()
		initial := &adldap.Entry{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				enrollmentAttr(schema.AttrObjectGUID, guid),
				enrollmentTextAttr("member;range=0-1", "CN=U0", "CN=U1"),
			},
		}
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{{
				DN: groupDN,
				Attributes: []adldap.Attribute{
					enrollmentAttr(schema.AttrObjectGUID, guid),
					enrollmentTextAttr("member;range=2-3", "CN=U2", "CN=U3"),
				},
			}}, nil
		})
		if _, err := directory.ReadRangedValues(t.Context(), searcher, initial, "member", directory.RangedOptions{MaxPages: 1}); !errors.Is(err, directory.ErrRangedLimitExceeded) {
			t.Fatalf("MaxPages err = %v, want ErrRangedLimitExceeded", err)
		}
		if _, err := directory.ReadRangedValues(t.Context(), searcher, initial, "member", directory.RangedOptions{MaxValues: 3}); !errors.Is(err, directory.ErrRangedLimitExceeded) {
			t.Fatalf("MaxValues err = %v, want ErrRangedLimitExceeded", err)
		}
	})

	t.Run("permission denied preserved", func(t *testing.T) {
		t.Parallel()
		initial := &adldap.Entry{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				enrollmentAttr(schema.AttrObjectGUID, guid),
				enrollmentTextAttr("member;range=0-1", "CN=U0", "CN=U1"),
			},
		}
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			return nil, ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied"))
		})
		_, err := directory.ReadRangedValues(t.Context(), searcher, initial, "member", directory.RangedOptions{})
		if !adldap.IsResultCode(err, adldap.ResultInsufficientAccessRights) {
			t.Fatalf("err = %v, want ResultInsufficientAccessRights", err)
		}
	})

	t.Run("deleted object mid-paging returns ErrNotFound", func(t *testing.T) {
		t.Parallel()
		initial := &adldap.Entry{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				enrollmentAttr(schema.AttrObjectGUID, guid),
				enrollmentTextAttr("member;range=0-1", "CN=U0", "CN=U1"),
			},
		}
		searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			return nil, nil
		})
		if _, err := directory.ReadRangedValues(t.Context(), searcher, initial, "member", directory.RangedOptions{}); !errors.Is(err, directory.ErrNotFound) {
			t.Fatalf("deleted mid-paging err = %v, want ErrNotFound", err)
		}
	})

	t.Run("malformed entry DN rejected", func(t *testing.T) {
		t.Parallel()
		entry := &adldap.Entry{DN: "not a valid dn"}
		noop := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
			t.Fatal("searcher should not be called")
			return nil, nil
		})
		if _, err := directory.ReadRangedValues(t.Context(), noop, entry, "member", directory.RangedOptions{}); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("malformed DN err = %v, want ErrMalformed", err)
		}
	})

	t.Run("ReadRangedBytesQuery and DN drift check", func(t *testing.T) {
		t.Parallel()
		sid1 := []byte{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
		sid2 := []byte{1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0}
		initial := &adldap.Entry{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				enrollmentAttr(schema.AttrObjectGUID, guid),
				{Name: "tokenGroups;range=0-0", Values: [][]byte{sid1}},
			},
		}
		q := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{{
				DN: groupDN,
				Attributes: []adldap.Attribute{
					enrollmentAttr(schema.AttrObjectGUID, guid),
					{Name: "tokenGroups;range=1-*", Values: [][]byte{sid2}},
				},
			}}, nil
		})
		got, err := directory.ReadRangedBytesQuery(t.Context(), q, initial, "tokenGroups", directory.RangedOptions{MaxValues: 5})
		if err != nil || len(got) != 2 || !bytes.Equal(got[0], sid1) || !bytes.Equal(got[1], sid2) {
			t.Fatalf("ReadRangedBytesQuery = (%v, %v)", got, err)
		}

		driftQ := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{{
				DN: "CN=Moved,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					enrollmentAttr(schema.AttrObjectGUID, guid),
					{Name: "tokenGroups;range=1-*", Values: [][]byte{sid2}},
				},
			}}, nil
		})
		if _, driftErr := directory.ReadRangedBytesQuery(t.Context(), driftQ, initial, "tokenGroups", directory.RangedOptions{}); !errors.Is(driftErr, directory.ErrRangedObjectDrift) {
			t.Fatalf("DN drift err = %v, want ErrRangedObjectDrift", driftErr)
		}

		chunk, err := directory.ExtractRangedChunk(initial, "tokenGroups", 0)
		if err != nil || !chunk.Present || !chunk.Ranged || chunk.Complete || chunk.Low != 0 || chunk.High != 0 || len(chunk.Values) != 1 {
			t.Fatalf("ExtractRangedChunk(initial) = (%+v, %v)", chunk, err)
		}
		if _, offsetErr := directory.ExtractRangedChunk(initial, "tokenGroups", 1); !errors.Is(offsetErr, directory.ErrIncompleteAttribute) {
			t.Fatalf("ExtractRangedChunk(wrong offset) err = %v, want ErrIncompleteAttribute", offsetErr)
		}
	})
}
