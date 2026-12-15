// Package automount reads and compiles AD automount configuration, owns native
// unit publication and reconciles automount triggers. Systemd alone manages
// filesystem mount/unmount jobs; adbind never requests those jobs.
package automount

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldappolicy"
	"github.com/otuschhoff/ldap/v3"
)

// Snapshot limits bound the number of directory objects and the bytes accepted
// for an entire sync snapshot or an individual attribute value.
const (
	MaxObjects       = 10000
	MaxSnapshotBytes = 32 << 20
	MaxValueBytes    = 64 << 10

	schemaRFC2307Bis     = "rfc2307bis"
	classAutomountMap    = "automountmap"
	classAutomount       = "automount"
	maxAutomountDNBytes  = 4096
	maxAutomountAttrs    = 128
	recordBudgetOverhead = 128
	attrBudgetOverhead   = 96
)

// Directory decoding errors distinguish invalid schema from objects outside
// the selected hierarchy and data that exceeds resource limits.
var (
	ErrSchema = errors.New("invalid automount directory schema")
	ErrScope  = errors.New("automount object is outside the selected hierarchy")
	ErrLimit  = errors.New("automount snapshot resource limit exceeded")
)

// Entry holds a directory entry's identity, change sequence, and raw map key
// and information string. It has not yet been checked against Sun map grammar.
type Entry struct {
	DN          string
	GUID        [16]byte
	USN         uint64
	Key         string
	Information string
}

// Map groups the entries of a decoded directory map with its directory
// identity and change sequence.
type Map struct {
	DN      string
	GUID    [16]byte
	USN     uint64
	Name    string
	Entries []Entry
}

// Snapshot contains only a complete, validated directory view. Map values still
// require Sun grammar/semantic validation by Compiler before publication.
type Snapshot struct {
	BaseDN     string
	Schema     string
	MasterMap  string
	RootGUID   [16]byte
	Maps       []Map
	Hash       [32]byte
	SourceHash [32]byte
	DC         string
	Identity   string
	origin     *Reader
	sequence   uint64
}

type schemaProfile struct {
	mapClass, mapName, entryClass, key, information string
}

func profile(name string) (schemaProfile, error) {
	switch name {
	case schemaRFC2307Bis:
		return schemaProfile{classAutomountMap, "automountmapname", classAutomount, "automountkey", "automountinformation"}, nil
	case "sun":
		return schemaProfile{classAutomountMap, "ou", classAutomount, "cn", "automountinformation"}, nil
	case "nis":
		return schemaProfile{"nismap", "nismapname", "nisobject", "cn", "nismapentry"}, nil
	default:
		return schemaProfile{}, fmt.Errorf("%w: unsupported profile", ErrSchema)
	}
}

type decodedRecord struct {
	rawDN      string
	dn         *ldap.DN
	key        string
	attributes map[string][]string
	guid       [16]byte
	usn        uint64
}

// record validates every returned attribute before retaining any model data.
func record(entry *ldap.Entry, budget *int) (decodedRecord, error) {
	if entry == nil {
		return decodedRecord{}, fmt.Errorf("%w: invalid record envelope", ErrSchema)
	}
	result, err := decodeRecord(entry, budget)
	return result, sourceFailure(entry.DN, err)
}

func decodeRecord(entry *ldap.Entry, budget *int) (decodedRecord, error) {
	if !text(entry.DN, maxAutomountDNBytes, false) || len(entry.Attributes) > maxAutomountAttrs {
		return decodedRecord{}, fmt.Errorf("%w: invalid record envelope", ErrSchema)
	}
	*budget += len(entry.DN) + recordBudgetOverhead
	if *budget > MaxSnapshotBytes {
		return decodedRecord{}, ErrLimit
	}
	dn, err := ldap.ParseDN(entry.DN)
	if err != nil || len(dn.RDNs) == 0 {
		return decodedRecord{}, fmt.Errorf("%w: malformed object DN", ErrSchema)
	}
	if !validRecordDNAttributes(dn) {
		return decodedRecord{}, fmt.Errorf("%w: malformed DN attribute", ErrSchema)
	}
	result := decodedRecord{rawDN: entry.DN, dn: dn, key: ldapcache.CanonicalDNKey(dn), attributes: make(map[string][]string)}
	for _, attribute := range entry.Attributes {
		if attribute == nil || !ldappolicy.AttributeName(strings.ToLower(attribute.Name)) {
			return decodedRecord{}, fmt.Errorf("%w: invalid, optioned or ranged attribute", ErrSchema)
		}
		name := strings.ToLower(attribute.Name)
		if _, exists := result.attributes[name]; exists {
			return decodedRecord{}, fmt.Errorf("%w: duplicate attribute description", ErrSchema)
		}
		values, valueErr := decodeAttributeValues(attribute, budget)
		if valueErr != nil {
			return decodedRecord{}, valueErr
		}
		result.attributes[name] = values
	}
	if classErr := validateRecordClasses(result.attributes["objectclass"]); classErr != nil {
		return decodedRecord{}, classErr
	}
	return result, nil
}

func validRecordDNAttributes(dn *ldap.DN) bool {
	for _, rdn := range dn.RDNs {
		for _, attribute := range rdn.Attributes {
			if !ldappolicy.DNAttributeType(attribute.Type) || !text(attribute.Value, maxAutomountDNBytes, false) {
				return false
			}
		}
	}
	return true
}

func decodeAttributeValues(attribute *ldap.EntryAttribute, budget *int) ([]string, error) {
	const valueBudgetOverhead = 32
	*budget += len(attribute.Name) + attrBudgetOverhead
	if *budget > MaxSnapshotBytes {
		return nil, ErrLimit
	}
	if len(attribute.ByteValues) != 0 {
		return checkedByteValues(attribute, budget)
	}
	if len(attribute.Values) > maxAutomountAttrs {
		return nil, ErrLimit
	}
	for _, value := range attribute.Values {
		*budget += len(value) + valueBudgetOverhead
		if len(value) > MaxValueBytes || *budget > MaxSnapshotBytes {
			return nil, ErrLimit
		}
	}
	return attribute.Values, nil
}

func checkedByteValues(attribute *ldap.EntryAttribute, budget *int) ([]string, error) {
	const valueBudgetOverhead = 32
	raw, values := attribute.ByteValues, attribute.Values
	hasText := len(values) != 0
	if hasText && len(values) != len(raw) {
		return nil, fmt.Errorf("%w: inconsistent attribute representations", ErrSchema)
	}
	if len(raw) > maxAutomountAttrs {
		return nil, ErrLimit
	}
	for index, value := range raw {
		*budget += len(value) + valueBudgetOverhead
		if len(value) > MaxValueBytes || *budget > MaxSnapshotBytes {
			return nil, ErrLimit
		}
		if hasText && values[index] != string(value) {
			return nil, fmt.Errorf("%w: inconsistent attribute representations", ErrSchema)
		}
	}
	if hasText {
		return values, nil
	}
	values = make([]string, len(raw))
	for index, value := range raw {
		values[index] = string(value)
	}
	return values, nil
}

func validateRecordClasses(classes []string) error {
	if len(classes) == 0 {
		return fmt.Errorf("%w: missing objectClass", ErrSchema)
	}
	for _, class := range classes {
		if !ldappolicy.AttributeName(strings.ToLower(class)) {
			return fmt.Errorf("%w: invalid objectClass", ErrSchema)
		}
	}
	return nil
}

func (r *decodedRecord) identity() (err error) {
	const (
		objectGUIDBytes = 16
		maxUSNDigits    = 20
	)
	defer func() { err = sourceFailure(r.rawDN, err) }()
	guid, err := r.single("objectguid")
	if err != nil || len(guid) != objectGUIDBytes {
		return fmt.Errorf("%w: missing or invalid objectGUID", ErrSchema)
	}
	copy(r.guid[:], guid)
	if r.guid == ([objectGUIDBytes]byte{}) {
		return fmt.Errorf("%w: zero objectGUID", ErrSchema)
	}
	usn, err := r.single("usnchanged")
	if err != nil || len(usn) > maxUSNDigits {
		return fmt.Errorf("%w: missing or invalid uSNChanged", ErrSchema)
	}
	for _, char := range usn {
		if char < '0' || char > '9' {
			return fmt.Errorf("%w: invalid uSNChanged", ErrSchema)
		}
	}
	r.usn, err = strconv.ParseUint(usn, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: invalid uSNChanged", ErrSchema)
	}
	return nil
}

func (r decodedRecord) single(name string) (string, error) {
	values := r.attributes[name]
	if len(values) != 1 || values[0] == "" {
		return "", sourceFailure(r.rawDN, fmt.Errorf("%w: required attribute %s must have exactly one nonempty value", ErrSchema, name))
	}
	return values[0], nil
}

func (r decodedRecord) hasClass(class string) bool {
	return slices.ContainsFunc(r.attributes["objectclass"], func(value string) bool { return strings.EqualFold(value, class) })
}

func (r decodedRecord) semanticClass() (string, error) {
	var found string
	for _, name := range []string{"automountmap", "automount", "nismap", "nisobject"} {
		if r.hasClass(name) {
			if found != "" {
				return "", sourceFailure(r.rawDN, fmt.Errorf("%w: mixed semantic object classes", ErrSchema))
			}
			found = name
		}
	}
	return found, nil
}

func decodeSnapshot(policy config.EffectiveAutomountSync, root *ldap.Entry, entries []*ldap.Entry) (*Snapshot, error) {
	return decodeSnapshotContext(context.Background(), policy, root, entries)
}

func decodeSnapshotContext(ctx context.Context, policy config.EffectiveAutomountSync, root *ldap.Entry, entries []*ldap.Entry) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("begin decoding automount snapshot: %w", err)
	}
	p, err := profile(policy.Schema)
	if err != nil {
		return nil, err
	}
	base, err := ldap.ParseDN(policy.BaseDN)
	if err != nil || len(base.RDNs) == 0 {
		return nil, fmt.Errorf("%w: invalid configured base", ErrSchema)
	}
	budget := 0
	ou, err := record(root, &budget)
	if err != nil {
		return nil, err
	}
	semantic, err := ou.semanticClass()
	if err != nil || semantic != "" || !ou.hasClass("organizationalunit") || !ou.dn.EqualFold(base) {
		return nil, fmt.Errorf("%w: selected base is not the requested OU", ErrScope)
	}
	if identityErr := ou.identity(); identityErr != nil {
		return nil, identityErr
	}
	if len(entries) > MaxObjects {
		return nil, ErrLimit
	}
	snapshot := &Snapshot{BaseDN: policy.BaseDN, Schema: policy.Schema, MasterMap: policy.MasterMap, RootGUID: ou.guid}
	maps, records, err := decodeSnapshotRecords(ctx, snapshot, p, base, entries, budget)
	if err != nil {
		return nil, err
	}
	if mapErr := verifySnapshotMaps(snapshot, maps); mapErr != nil {
		return nil, mapErr
	}
	if assignErr := assignSnapshotEntries(ctx, snapshot, p, maps, records); assignErr != nil {
		return nil, assignErr
	}
	if hashErr := hashSnapshot(ctx, snapshot); hashErr != nil {
		return nil, hashErr
	}
	return snapshot, nil
}

type snapshotIndex struct {
	maps  map[string]int
	names map[string]bool
	seen  map[string]bool
	guids map[[16]byte]bool
}

func decodeSnapshotRecords(ctx context.Context, snapshot *Snapshot, p schemaProfile, base *ldap.DN, entries []*ldap.Entry, budget int) (map[string]int, []decodedRecord, error) {
	index := snapshotIndex{
		maps: make(map[string]int), names: make(map[string]bool), seen: make(map[string]bool),
		guids: map[[16]byte]bool{snapshot.RootGUID: true},
	}
	records := make([]decodedRecord, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, fmt.Errorf("decode automount directory entries: %w", err)
		}
		r, class, err := index.decodeRecord(entry, &budget, base, p)
		if err != nil {
			return nil, nil, err
		}
		switch class {
		case p.mapClass:
			if err := index.addMap(snapshot, r, entry.DN, p); err != nil {
				return nil, nil, err
			}
		case p.entryClass:
			records = append(records, r)
		}
	}
	return index.maps, records, nil
}

func (i snapshotIndex) decodeRecord(entry *ldap.Entry, budget *int, base *ldap.DN, p schemaProfile) (decodedRecord, string, error) {
	r, err := record(entry, budget)
	if err != nil {
		return decodedRecord{}, "", err
	}
	if !base.AncestorOfFold(r.dn) || i.seen[r.key] {
		return decodedRecord{}, "", sourceFailure(r.rawDN, fmt.Errorf("%w: duplicate or out-of-scope object", ErrScope))
	}
	i.seen[r.key] = true
	class, err := r.semanticClass()
	if err != nil || class == "" {
		return r, class, err
	}
	if class != p.mapClass && class != p.entryClass {
		return decodedRecord{}, "", sourceFailure(r.rawDN, fmt.Errorf("%w: incompatible schema profile", ErrSchema))
	}
	if identityErr := r.identity(); identityErr != nil {
		return decodedRecord{}, "", identityErr
	}
	if i.guids[r.guid] {
		return decodedRecord{}, "", sourceFailure(r.rawDN, fmt.Errorf("%w: duplicate objectGUID", ErrSchema))
	}
	i.guids[r.guid] = true
	return r, class, nil
}

func (i snapshotIndex) addMap(snapshot *Snapshot, r decodedRecord, dn string, p schemaProfile) error {
	name, err := r.single(p.mapName)
	if err != nil || !text(name, 255, false) || snapshot.Schema == "rfc2307bis" && !ascii(name) {
		return sourceFailure(r.rawDN, fmt.Errorf("%w: invalid map name for selected profile", ErrSchema))
	}
	if i.names[name] {
		return sourceFailure(r.rawDN, fmt.Errorf("%w: duplicate map name", ErrSchema))
	}
	i.names[name] = true
	i.maps[r.key] = len(snapshot.Maps)
	snapshot.Maps = append(snapshot.Maps, Map{DN: dn, GUID: r.guid, USN: r.usn, Name: name})
	return nil
}

func verifySnapshotMaps(snapshot *Snapshot, maps map[string]int) error {
	masterFound := false
	for _, m := range snapshot.Maps {
		masterFound = masterFound || m.Name == snapshot.MasterMap
		dn, err := ldap.ParseDN(m.DN)
		if err != nil || dn == nil {
			return sourceFailure(m.DN, fmt.Errorf("%w: invalid map DN", ErrSchema))
		}
		for ancestor := 1; ancestor < len(dn.RDNs); ancestor++ {
			if _, exists := maps[ldapcache.CanonicalDNKey(&ldap.DN{RDNs: dn.RDNs[ancestor:]})]; exists {
				return sourceFailure(m.DN, fmt.Errorf("%w: nested map membership", ErrSchema))
			}
		}
	}
	if !masterFound {
		return fmt.Errorf("%w: selected master map is missing", ErrSchema)
	}
	return nil
}

func assignSnapshotEntries(ctx context.Context, snapshot *Snapshot, p schemaProfile, maps map[string]int, records []decodedRecord) error {
	keys := make(map[string]map[string]bool)
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("assign decoded entries to automount maps: %w", err)
		}
		parent := ldapcache.CanonicalDNKey(&ldap.DN{RDNs: r.dn.RDNs[1:]})
		index, found := maps[parent]
		if !found {
			return sourceFailure(r.rawDN, fmt.Errorf("%w: orphan or non-child entry", ErrSchema))
		}
		m := &snapshot.Maps[index]
		entry, err := decodeMapEntry(r, p, snapshot.Schema, m.Name)
		if err != nil {
			return err
		}
		if keys[parent] == nil {
			keys[parent] = make(map[string]bool)
		}
		if keys[parent][entry.Key] && (m.Name != snapshot.MasterMap || entry.Key != "/-") {
			return sourceFailure(r.rawDN, fmt.Errorf("%w: duplicate map key", ErrSchema))
		}
		keys[parent][entry.Key] = true
		m.Entries = append(m.Entries, entry)
	}
	return nil
}

func decodeMapEntry(r decodedRecord, p schemaProfile, schema, mapName string) (Entry, error) {
	key, keyErr := r.single(p.key)
	information, valueErr := r.single(p.information)
	if keyErr != nil || valueErr != nil || !text(key, 4096, false) || !text(information, MaxValueBytes, true) ||
		!ascii(information) || schema == "rfc2307bis" && !ascii(key) {
		return Entry{}, sourceFailure(r.rawDN, fmt.Errorf("%w: invalid key or map value for selected profile", ErrSchema))
	}
	if schema == "nis" {
		name, err := r.single("nismapname")
		if err != nil || name != mapName {
			return Entry{}, sourceFailure(r.rawDN, fmt.Errorf("%w: NIS entry membership does not match parent map", ErrSchema))
		}
	}
	return Entry{DN: r.rawDN, GUID: r.guid, USN: r.usn, Key: key, Information: information}, nil
}

func hashSnapshot(ctx context.Context, snapshot *Snapshot) error {
	slices.SortFunc(snapshot.Maps, func(a, b Map) int { return strings.Compare(a.Name, b.Name) })
	h := sha256.New()
	writeHash(h, snapshot.BaseDN, snapshot.Schema, snapshot.MasterMap, string(snapshot.RootGUID[:]))
	for index := range snapshot.Maps {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("sort decoded automount maps: %w", err)
		}
		m := &snapshot.Maps[index]
		slices.SortFunc(m.Entries, func(a, b Entry) int {
			if compare := strings.Compare(a.Key, b.Key); compare != 0 {
				return compare
			}
			left, _ := ldap.ParseDN(a.DN)
			right, _ := ldap.ParseDN(b.DN)
			return strings.Compare(ldapcache.CanonicalDNKey(left), ldapcache.CanonicalDNKey(right))
		})
		dn, err := ldap.ParseDN(m.DN)
		if err != nil || dn == nil {
			return sourceFailure(m.DN, ErrSchema)
		}
		writeHash(h, "map", ldapcache.CanonicalDNKey(dn), m.Name, string(m.GUID[:]), strconv.Itoa(len(m.Entries)))
		for _, entry := range m.Entries {
			dn, err := ldap.ParseDN(entry.DN)
			if err != nil || dn == nil {
				return sourceFailure(entry.DN, ErrSchema)
			}
			writeHash(h, "entry", ldapcache.CanonicalDNKey(dn), string(entry.GUID[:]), entry.Key, entry.Information)
		}
	}
	copy(snapshot.Hash[:], h.Sum(nil))
	return nil
}

func writeHash(h hash.Hash, fields ...string) {
	var length [8]byte
	for _, field := range fields {
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		h.Write(length[:])
		h.Write([]byte(field))
	}
}

func text(value string, limit int, tabs bool) bool {
	return automountmap.ValidText(value, limit, tabs)
}

func ascii(value string) bool {
	for _, char := range value {
		if char > 127 {
			return false
		}
	}
	return true
}
