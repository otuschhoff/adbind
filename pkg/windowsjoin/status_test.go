package windowsjoin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func publishedForStatus(t *testing.T) (Record, []byte) {
	t.Helper()
	f, o := newFixture(t)
	if _, err := (Lifecycle{Remote: f, Store: f}).Run(t.Context(), f.plan, o); err != nil {
		t.Fatal(err)
	}
	return f.record, f.candidate
}

func TestLocalStatusBoundaries(t *testing.T) {
	for _, kind := range []string{
		"ownership", "operation", "recovery", "missing candidate", "missing keytab",
		"unreadable", "hash", "invalid aes", "ambiguous creation", "planned", "compensated", "ownership stage",
		"foreign plan", "invalid host", "cancelled", "unexpected candidate",
	} {
		t.Run(kind, func(t *testing.T) {
			r, candidate := publishedForStatus(t)
			ownership := kind == "ownership" || kind == "ownership stage"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch kind {
			case "recovery", "missing candidate", "unreadable", "hash", "invalid aes":
				r.Stage = RecoveryRequired
			case "ambiguous creation":
				r.Stage, r.Object, r.KeytabSHA256 = RecoveryRequired, Identity{}, ""
			case "planned":
				r.Stage, r.Object, r.KeytabSHA256 = Planned, Identity{}, ""
			case "compensated":
				r.Stage, r.KeytabSHA256 = Compensated, ""
			case "ownership stage":
				r.Stage = RecoveryRequired
			case "foreign plan":
				r.Plan.Server = "evil.invalid"
			case "invalid host":
				r.Host.GUID = ""
			case "cancelled":
				cancel()
			case "unexpected candidate":
				r.Stage, r.KeytabSHA256 = PasswordChanged, ""
			}
			if kind == "invalid aes" {
				candidate = []byte("invalid keytab")
				digest := sha256.Sum256(candidate)
				r.KeytabSHA256 = hex.EncodeToString(digest[:])
			}
			var buffers [][]byte
			reads := 0
			view, err := inspectArtifacts(ctx, r, ownership, nil, func(name string, maximum int64) ([]byte, error) {
				reads++
				if maximum != 65536 {
					t.Fatal("unbounded credential inspection")
				}
				if kind == "unreadable" {
					return nil, errors.New("DO-NOT-LOG")
				}
				if kind == "missing candidate" && name != r.Plan.Keytab ||
					kind == "missing keytab" && name == r.Plan.Keytab ||
					kind == "ambiguous creation" || kind == "planned" || kind == "compensated" {
					return nil, os.ErrNotExist
				}
				data := bytes.Clone(candidate)
				if kind == "hash" {
					data[0] ^= 1
				}
				buffers = append(buffers, data)
				return data, nil
			})
			if kind == "ownership" || kind == "operation" {
				if err != nil || view.Status != "published_local" || view.KeytabState != "valid_aes_local" {
					t.Fatal("valid local publication not confirmed", view, err)
				}
			} else if kind == "planned" || kind == "compensated" {
				if err != nil || view.CandidateState != "not_staged" || view.KeytabState != "not_checked" {
					t.Fatal("pre-write or compensated record invented credential validity", view, err)
				}
			} else if err == nil {
				t.Fatal("unproven evidence became success", view)
			}
			if kind == "ambiguous creation" || kind == "recovery" {
				if !errors.Is(err, ErrRecoveryRequired) || view.Status != "recovery_required" {
					t.Fatal("recorded recovery was not surfaced", view, err)
				}
			}
			if kind == "ownership stage" || kind == "foreign plan" || kind == "invalid host" || kind == "cancelled" {
				if reads != 0 || view.SchemaVersion != 0 {
					t.Fatal("invalid record/cancellation reached artifacts", view)
				}
			} else if view.RemoteState != "not_checked" || view.Replication != "not_checked" ||
				view.LiveJoin != "unqualified" || view.ServiceAction != "none" || !view.ReadOnly {
				t.Fatal("local inspection claimed remote verification/mutation", view)
			}
			if err != nil && strings.Contains(err.Error(), "DO-NOT-LOG") {
				t.Fatal("secret-bearing read diagnostic escaped")
			}
			for _, data := range buffers {
				if len(bytes.Trim(data, "\x00")) != 0 {
					t.Fatal("inspection retained credential bytes")
				}
			}
			encoded, err := json.Marshal(view)
			if err != nil || strings.Contains(string(encoded), "KeyValue") || strings.Contains(string(encoded), "DO-NOT-LOG") {
				t.Fatal("status exposed credentials")
			}
		})
	}
}

func TestLocalStatusOptions(t *testing.T) {
	valid := StatusOptions{OwnershipRecord: `C:\Private\ownership.json`, Timeout: 10 * time.Second}
	if err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"path", "operation", "low timeout", "high timeout"} {
		opts := valid
		switch kind {
		case "path":
			opts.OwnershipRecord = ""
		case "operation":
			opts.OperationID = "../escape"
		case "low timeout":
			opts.Timeout = time.Millisecond
		case "high timeout":
			opts.Timeout = 31 * time.Second
		}
		if err := opts.validate(); err == nil {
			t.Fatal("invalid status options accepted", kind)
		}
	}
}

func TestHistoricalStatusAndPublishedOwnershipConflicts(t *testing.T) {
	old, oldKeys := publishedForStatus(t)
	for _, kind := range []string{"superseded", "same", "different object", "different hash", "different operation", "rollback", "kvno", "ownership stage"} {
		t.Run(kind, func(t *testing.T) {
			current := old
			keys := oldKeys
			switch kind {
			case "superseded", "kvno":
				current.Generation++
				current.OperationID = strings.Repeat("b", 32)
				current.NewObject = false
				current.Plan.Mode = "rotate"
				if kind != "kvno" {
					current.Object.KVNO++
				}
				keys = fixtureKeytab(current.Plan, current.Object)
				hash := sha256.Sum256(keys)
				current.KeytabSHA256 = hex.EncodeToString(hash[:])
			case "different object":
				current.Object.SID = "S-1-5-21-5-7-6-7777"
			case "different hash":
				current.KeytabSHA256 = strings.Repeat("a", 64)
			case "different operation":
				current.OperationID = strings.Repeat("b", 32)
			case "rollback":
				current.Generation = 0
			case "ownership stage":
				current.Stage = RecoveryRequired
			}
			reads := 0
			view, err := inspectArtifacts(t.Context(), old, false, &current, func(name string, _ int64) ([]byte, error) {
				reads++
				if name == old.Plan.Keytab {
					return bytes.Clone(keys), nil
				}
				return bytes.Clone(oldKeys), nil
			})
			if kind == "superseded" {
				if err != nil || view.Status != "superseded_local" || view.CandidateState != "valid_aes_local" ||
					view.KeytabState != "newer_published_generation" || view.PublishedGeneration != 2 ||
					view.PublishedOperationID != current.OperationID {
					t.Fatal("historical valid rotation treated as corruption", view, err)
				}
			} else if kind == "same" {
				if err != nil || view.Status != "published_local" {
					t.Fatal("matching ownership failed", view, err)
				}
			} else if err == nil || reads != 0 || view.SchemaVersion != 0 {
				t.Fatal("conflicting published evidence reached credential validation", view, err)
			}
		})
	}
}
