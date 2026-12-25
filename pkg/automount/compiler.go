package automount

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/ldap/v3"
)

// MaxMountPairs bounds the compiled targets, each rendered as a mount and an
// automount unit.
const (
	MaxMountPairs         = 10000
	maxProtectedPaths     = 64
	maxAutomountPathBytes = 4096
)

// Provenance identifies the directory map, entry, and key that supplied a record.
type Provenance struct {
	MapDN, EntryDN, Key string
}

// Mount describes one validated target and source with resolved options and
// timeouts. It retains both mount-entry and master-entry provenance.
type Mount struct {
	Where, What, Type         string
	Options                   []Option
	IdleTimeout, MountTimeout time.Duration
	Source, MasterSource      Provenance
}

// Compilation holds the validated mounts, unreferenced map names, and
// fingerprints tying the result to its directory snapshot and source.
// Do not modify it before passing it to Render, which verifies its seal.
type Compilation struct {
	Mounts       []Mount
	Unreferenced []string
	Hash         [32]byte
	SnapshotHash [32]byte
	SourceHash   [32]byte
	compiler     *Compiler
	seal         [32]byte
}

// CredentialsVerifier verifies metadata only; it must not read credential data.
type CredentialsVerifier func(context.Context, string) error

// Compiler applies a frozen synchronization policy and protected-path set
// when compiling directory snapshots and rendering systemd units.
type Compiler struct {
	policy      config.EffectiveAutomountSync
	protected   []string
	credentials CredentialsVerifier
	policyHash  [32]byte
}

// NewCompiler freezes policy. A nil verifier uses Linux's no-follow metadata
// verifier. Additional protected paths cover the active configuration file and
// alternate instance state. Compilation never traverses a target mountpoint.
func NewCompiler(cfg *config.Config, verifier CredentialsVerifier, protectedPaths ...string) (*Compiler, error) {
	cfg = cfg.Snapshot()
	if cfg == nil {
		return nil, errors.New("automount compilation requires configuration")
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, fmt.Errorf("validate automount compiler configuration: %w", err)
	}
	policy, err := cfg.EffectiveAutomountSync()
	if err != nil {
		return nil, fmt.Errorf("resolve automount compiler policy: %w", err)
	}
	if !policy.Enabled {
		return nil, errors.New("automount compilation requires enabled policy")
	}
	if len(protectedPaths) > maxProtectedPaths {
		return nil, ErrLimit
	}
	if verifier == nil {
		verifier = verifyCredentials
	}
	c := &Compiler{
		policy: policy, credentials: verifier,
		protected: []string{"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/run", "/root", "/var/run", "/var/lib/systemd", "/var/lib/dbus", "/var/lib/adbind", "/var/log/adbind"},
	}
	c.protected = append(c.protected, configuredProtectedPaths(cfg)...)
	c.protected = append(c.protected, protectedPaths...)
	if resolveErr := resolveProtectedPaths(c.protected); resolveErr != nil {
		return nil, resolveErr
	}
	body, err := json.Marshal(struct {
		Policy    config.EffectiveAutomountSync
		Protected []string
	}{c.policy, c.protected})
	if err != nil {
		return nil, &operationError{"encode compilation policy for hashing", err}
	}
	c.policyHash = sha256.Sum256(body)
	return c, nil
}

func configuredProtectedPaths(cfg *config.Config) []string {
	var paths []string
	if cfg.Kerberos != nil {
		paths = append(paths, cfg.Kerberos.Keytab, cfg.Kerberos.JoinIdentityFile)
	}
	paths = append(paths, cfg.LDAP.TLSCAFile)
	if cfg.Logging != nil {
		paths = append(paths, cfg.Logging.File.Path, cfg.Logging.Syslog.TLSCAFile, cfg.Logging.Syslog.TLSCertificate, cfg.Logging.Syslog.TLSPrivateKey)
	}
	if cfg.Listeners != nil && cfg.Listeners.LDAP != nil {
		paths = append(paths, cfg.Listeners.LDAP.TLSCertificate, cfg.Listeners.LDAP.TLSPrivateKey)
	}
	return paths
}

func resolveProtectedPaths(paths []string) error {
	for i, resource := range paths {
		if resource == "" {
			continue
		}
		resolvedResource, absErr := filepath.Abs(resource)
		if absErr != nil {
			return &operationError{"resolve protected resource path", absErr}
		}
		if !canonicalAbsolute(resolvedResource) {
			return errors.New("protected resource must be a canonical absolute non-root path of at most 4096 bytes")
		}
		paths[i] = resolvedResource
	}
	return nil
}

func canonicalAbsolute(value string) bool {
	return text(value, maxAutomountPathBytes, false) && path.IsAbs(value) && value != "/" && path.Clean(value) == value
}

func within(value, root string) bool { return value == root || strings.HasPrefix(value, root+"/") }

func (c *Compiler) target(dn, value string) error {
	if !canonicalAbsolute(value) {
		return parseError(dn, ErrPolicy, "target must be a canonical absolute non-root path", 0)
	}

	allowed := false
	for _, root := range c.policy.AllowedMountRoots {
		allowed = allowed || value != root && within(value, root)
	}
	if !allowed {
		return parseError(dn, ErrPolicy, "target must be strictly beneath an allowed mount root", 0)
	}
	for _, protected := range c.protected {
		if protected != "" && (within(value, protected) || within(protected, value)) {
			return parseError(dn, ErrPolicy, "target overlaps critical host or adbind resources", 0)
		}
	}
	return nil
}

func (c *Compiler) masterBase(dn, value string) error {
	allowed := false
	for _, root := range c.policy.AllowedMountRoots {
		allowed = allowed || within(value, root)
	}
	if !allowed {
		return parseError(dn, ErrPolicy, "indirect base must be within an allowed mount root", 0)
	}
	for _, protected := range c.protected {
		if protected != "" && within(value, protected) {
			return parseError(dn, ErrPolicy, "indirect base lies within critical host or adbind resources", 0)
		}
	}
	return nil
}

func validateKey(dn, key string, direct bool) error {
	if !text(key, maxAutomountPathBytes, false) {
		return parseError(dn, ErrSyntax, "invalid explicit key", 0)
	}
	if strings.ContainsAny(key, "*$`") || strings.HasPrefix(key, "+") || key == "-hosts" {
		return parseError(dn, ErrUnsupported, "wildcard, substitution, include or hosts key", 0)
	}
	if direct {
		if !canonicalAbsolute(key) {
			return parseError(dn, ErrPolicy, "direct key must be a canonical absolute path", 0)
		}
	} else if key == "." || key == ".." || strings.Contains(key, "/") {
		return parseError(dn, ErrUnsupported, "indirect key must be one finite directory component", 0)
	}
	return nil
}

func resolveReference(dn string, token Token, names, dns map[string]int, master int) (int, error) {
	ref := token.Text
	for i := range len(ref) {
		ch := ref[i]
		if (ch == '$' || ch == '`' || ch == '*') && !token.Escaped[i] {
			return 0, parseError(dn, ErrUnsupported, "dynamic map-reference expansion", token.offset(i))
		}
	}
	index, found := names[ref]
	if strings.HasPrefix(ref, "ldap:") || strings.HasPrefix(ref, "ldap,sun:") {
		key, err := ldapReferenceKey(dn, token)
		if err != nil {
			return 0, err
		}
		index, found = dns[key]
	} else if strings.Contains(ref, ":") || strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "+") ||
		strings.HasPrefix(ref, "-") {
		return 0, parseError(dn, ErrUnsupported, "external, executable, included or non-Sun map source", token.Start)
	}
	if !found {
		return 0, parseError(dn, ErrReference, "referenced map is absent from the selected snapshot", token.Start)
	}
	if index == master {
		return 0, parseError(dn, ErrUnsupported, "recursive master reference", token.Start)
	}
	return index, nil
}

func ldapReferenceKey(dn string, token Token) (string, error) {
	_, ref, _ := strings.Cut(token.Text, ":")
	if strings.HasPrefix(ref, "//") {
		return "", parseError(dn, ErrUnsupported, "LDAP URLs and server selection are forbidden", token.Start)
	}
	parsed, err := adldap.ParseDN(ref)
	if err != nil || len(parsed.RDNs()) == 0 {
		return "", parseError(dn, ErrReference, "LDAP reference must be an in-tree map DN", token.Start)
	}
	return ldapcache.CanonicalSDKDNKey(parsed), nil
}

func substitute(dn string, token Token, key string) (string, error) {
	var value strings.Builder
	for i := range len(token.Text) {
		ch := token.Text[i]
		if !token.Escaped[i] && (ch == '$' || ch == '`') {
			return "", parseError(dn, ErrUnsupported, "variable, user or executable location expansion", token.offset(i))
		}
		if ch == '&' && !token.Escaped[i] {
			value.WriteString(key)
		} else {
			value.WriteByte(ch)
		}
		if value.Len() > MaxValueBytes {
			return "", sourceFailure(dn, ErrLimit)
		}
	}
	return value.String(), nil
}

func networkHost(value string) bool {
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		ip, err := netip.ParseAddr(value[1 : len(value)-1])
		return err == nil && ip.Is6()
	}
	if value == "" || len(value) > 253 {
		return false
	}
	for _, ch := range value {
		letter := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z'
		digit := ch >= '0' && ch <= '9'
		if !letter && !digit && ch != '.' && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

func location(dn, value, fstype string) (string, error) {
	if strings.Contains(value, ":=") && !strings.Contains(value, ":/") {
		return "", parseError(dn, ErrUnsupported, "AMD map grammar", 0)
	}
	switch fstype {
	case "nfs", "nfs4":
		return nfsLocation(dn, value)
	case "cifs":
		value = strings.TrimPrefix(value, ":")
		if !strings.HasPrefix(value, "//") {
			return "", parseError(dn, ErrSyntax, "CIFS requires one //server/share source", 0)
		}
		server, share, found := strings.Cut(value[2:], "/")
		if !found || !networkHost(server) || share == "" || strings.HasPrefix(share, "/") || strings.ContainsAny(share, "\\") {
			return "", parseError(dn, ErrSyntax, "invalid CIFS server/share or embedded credentials", 0)
		}
		return value, nil
	default:
		if !strings.HasPrefix(value, ":/") || !text(value[1:], 4096, true) || path.Clean(value[1:]) != value[1:] {
			return "", parseError(dn, ErrSyntax, "local filesystems require one canonical :/source", 0)
		}
		return value[1:], nil
	}
}

func nfsLocation(dn, value string) (string, error) {
	colon := strings.IndexByte(value, ':')
	if strings.HasPrefix(value, "[") {
		if end := strings.Index(value, "]:"); end >= 0 {
			colon = end + 1
		}
	}
	if colon < 0 {
		return "", parseError(dn, ErrUnsupported, "NFS requires a single host:/export source", 0)
	}
	host, export := value[:colon], value[colon+1:]
	if strings.ContainsAny(host, ",()") {
		return "", parseError(dn, ErrUnsupported, "replicated or weighted NFS source", 0)
	}
	if !networkHost(host) || !strings.HasPrefix(export, "/") || !text(export, MaxValueBytes, true) {
		return "", parseError(dn, ErrSyntax, "invalid NFS host or absolute export", 0)
	}
	return value, nil
}

func (c *Compiler) effectiveOptions(ctx context.Context, dn string, options []Option) (string, []Option, error) {
	fstype := "nfs"
	bind := false
	var forwarded []Option
	for _, option := range options {
		if option.Name == "fstype" {
			fstype = option.Value
			continue
		}
		bind = bind || option.Name == "bind"
		forwarded = append(forwarded, option)
	}
	if !slices.Contains(c.policy.AllowedFSTypes, fstype) {
		return "", nil, parseError(dn, ErrPolicy, "filesystem type is not locally allowed", 0)
	}
	if bind != (fstype == "none") {
		return "", nil, parseError(dn, ErrUnsupported, "bind is supported only as fstype=none and is required for that type", 0)
	}
	for _, option := range forwarded {
		if option.Name == "username" && strings.Contains(option.Value, "%") {
			return "", nil, parseError(dn, ErrPolicy, "legacy username/password combinations are forbidden", 0)
		}
		if option.Name != "credentials" && option.Name != "cred" {
			continue
		}
		if err := c.checkCredentialOption(ctx, dn, fstype, option); err != nil {
			return "", nil, err
		}
	}
	return fstype, forwarded, nil
}

func (c *Compiler) checkCredentialOption(ctx context.Context, dn, fstype string, option Option) error {
	if fstype != "cifs" || !option.HasValue || !canonicalAbsolute(option.Value) || !strings.HasPrefix(option.Value, "/etc/adbind/mount-credentials/") {
		return parseError(dn, ErrCredentials, "credentials require a canonical CIFS file beneath /etc/adbind/mount-credentials", 0)
	}
	if err := c.credentials(ctx, option.Value); err != nil {
		return sourceFailure(dn, errors.Join(ErrCredentials, &operationError{"credential metadata verification", err}))
	}
	return nil
}

func (c *Compiler) mount(ctx context.Context, entry Entry, record *MountRecord, inherited []Option) (Mount, error) {
	if record == nil {
		return Mount{}, sourceFailure(entry.DN, ErrSchema)
	}
	options := append(slices.Clone(inherited), record.Options...)
	m := Mount{MountTimeout: c.policy.MountTimeout, IdleTimeout: c.policy.IdleTimeout}
	var err error
	m.Type, m.Options, err = c.effectiveOptions(ctx, entry.DN, options)
	if err != nil {
		return Mount{}, err
	}
	value, err := substitute(entry.DN, record.Location, entry.Key)
	if err != nil {
		return Mount{}, err
	}
	m.What, err = location(entry.DN, value, m.Type)
	if err != nil {
		return Mount{}, err
	}
	return m, nil
}

// Compile is all-or-nothing, including unused map entries. Host collision and
// target-directory inspection belong to the later pre-publication boundary.
func (c *Compiler) Compile(ctx context.Context, snapshot *Snapshot) (*Compilation, error) {
	if c == nil || ctx == nil || snapshot == nil {
		return nil, errors.New("automount compilation requires compiler, context and snapshot")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("begin automount compilation: %w", err)
	}
	if snapshot.BaseDN != c.policy.BaseDN || snapshot.Schema != c.policy.Schema || snapshot.MasterMap != c.policy.MasterMap {
		return nil, sourceFailure(snapshot.BaseDN, ErrScope)
	}
	snapshot, compileErr := c.validatedSnapshot(ctx, snapshot)
	if compileErr != nil {
		return nil, compileErr
	}
	names, dns, master, err := indexCompilerMaps(snapshot, c.policy.MasterMap)
	if err != nil {
		return nil, err
	}
	mountRecords, err := parseCompilerMaps(ctx, snapshot, master)
	if err != nil {
		return nil, err
	}
	result := &Compilation{SnapshotHash: snapshot.Hash, SourceHash: snapshot.SourceHash}
	referenced := map[int]bool{master: true}
	if err := c.expandMasterMap(ctx, snapshot, names, dns, master, mountRecords, referenced, result); err != nil {
		return nil, err
	}
	if err := c.checkUnreferencedMaps(ctx, snapshot, referenced, mountRecords, result); err != nil {
		return nil, err
	}
	if err := hashCompiledMounts(ctx, result); err != nil {
		return nil, err
	}
	result.compiler = c
	result.seal, compileErr = compilationSeal(ctx, result)
	if compileErr != nil {
		return nil, compileErr
	}
	return result, nil
}

func (c *Compiler) expandMasterMap(ctx context.Context, snapshot *Snapshot, names, dns map[string]int, master int, mountRecords map[string]*MountRecord, referenced map[int]bool, result *Compilation) error {
	bytes := 0
	for _, entry := range snapshot.Maps[master].Entries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("compile master map entries: %w", err)
		}
		record, index, err := c.compileMasterEntry(ctx, entry, snapshot, names, dns, master)
		if err != nil {
			return err
		}
		referenced[index] = true
		for _, child := range snapshot.Maps[index].Entries {
			mount, err := c.compileReferencedMount(ctx, entry, child, mountRecords[child.DN], record)
			if err != nil {
				return err
			}
			mount.Source = Provenance{snapshot.Maps[index].DN, child.DN, child.Key}
			mount.MasterSource = Provenance{snapshot.Maps[master].DN, entry.DN, entry.Key}
			bytes += compiledMountBytes(mount)
			if len(result.Mounts) == MaxMountPairs || bytes > MaxSnapshotBytes {
				return sourceFailure(child.DN, ErrLimit)
			}
			result.Mounts = append(result.Mounts, mount)
		}
	}
	return nil
}

func indexCompilerMaps(snapshot *Snapshot, masterName string) (map[string]int, map[string]int, int, error) {
	names, dns := make(map[string]int), make(map[string]int)
	master := -1
	for i, m := range snapshot.Maps {
		names[m.Name] = i
		dn, err := adldap.ParseDN(m.DN)
		if err != nil || dn == nil {
			return nil, nil, 0, sourceFailure(m.DN, ErrSchema)
		}
		dns[ldapcache.CanonicalSDKDNKey(dn)] = i
		if m.Name == masterName {
			master = i
		}
	}
	return names, dns, master, nil
}

func parseCompilerMaps(ctx context.Context, snapshot *Snapshot, master int) (map[string]*MountRecord, error) {
	mountRecords := make(map[string]*MountRecord)
	parserBytes := 0
	for i, m := range snapshot.Maps {
		if i == master {
			continue
		}
		for _, entry := range m.Entries {
			record, err := parseCompilerEntry(ctx, entry)
			if err != nil {
				return nil, err
			}
			parserBytes += len(entry.DN) + len(record.Location.Text) + len(record.Location.Raw) + len(record.Location.Escaped) + len(record.Location.Quotes) + 128
			parserBytes += optionBytes(record.Options)
			if parserBytes > MaxSnapshotBytes {
				return nil, sourceFailure(entry.DN, ErrLimit)
			}
			mountRecords[entry.DN] = record
		}
	}
	return mountRecords, nil
}

func parseCompilerEntry(ctx context.Context, entry Entry) (*MountRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("validate automount map entries: %w", err)
	}
	if err := validateKey(entry.DN, entry.Key, strings.HasPrefix(entry.Key, "/")); err != nil {
		return nil, err
	}
	return ParseMount(entry.DN, entry.Information)
}

func (c *Compiler) compileMasterEntry(ctx context.Context, entry Entry, snapshot *Snapshot, names, dns map[string]int, master int) (*MasterRecord, int, error) {
	if entry.Key != "/-" {
		if err := validateKey(entry.DN, entry.Key, true); err != nil {
			return nil, 0, err
		}
		if err := c.masterBase(entry.DN, entry.Key); err != nil {
			return nil, 0, err
		}
	}
	record, err := ParseMaster(entry.DN, entry.Information)
	if err != nil {
		return nil, 0, err
	}
	index, err := resolveReference(entry.DN, record.Reference, names, dns, master)
	if err != nil {
		return nil, 0, err
	}
	if len(snapshot.Maps[index].Entries) == 0 {
		if _, _, err := c.effectiveOptions(ctx, entry.DN, record.Options); err != nil {
			return nil, 0, err
		}
	}
	return record, index, nil
}

func (c *Compiler) compileReferencedMount(ctx context.Context, entry, child Entry, childRecord *MountRecord, record *MasterRecord) (Mount, error) {
	if err := ctx.Err(); err != nil {
		return Mount{}, fmt.Errorf("compile referenced map entries: %w", err)
	}
	direct := entry.Key == "/-"
	if err := validateKey(child.DN, child.Key, direct); err != nil {
		return Mount{}, err
	}
	mount, err := c.mount(ctx, child, childRecord, record.Options)
	if err != nil {
		return Mount{}, err
	}
	mount.Where = child.Key
	if !direct {
		mount.Where = entry.Key + "/" + child.Key
	}
	if err := c.target(child.DN, mount.Where); err != nil {
		return Mount{}, err
	}
	if record.IdleTimeout != nil {
		mount.IdleTimeout = *record.IdleTimeout
	}
	return mount, nil
}

func compiledMountBytes(mount Mount) int {
	return len(mount.Where) + len(mount.What) + len(mount.Source.EntryDN) + len(mount.MasterSource.EntryDN) +
		len(mount.Source.MapDN) + len(mount.MasterSource.MapDN) + len(mount.Source.Key) + len(mount.MasterSource.Key) +
		256 + optionBytes(mount.Options)
}

func optionBytes(options []Option) int {
	var total int
	for _, option := range options {
		total += len(option.Name) + len(option.Value) + 64
	}
	return total
}

func (c *Compiler) checkUnreferencedMaps(ctx context.Context, snapshot *Snapshot, referenced map[int]bool, mountRecords map[string]*MountRecord, result *Compilation) error {
	for i, m := range snapshot.Maps {
		if referenced[i] {
			continue
		}
		result.Unreferenced = append(result.Unreferenced, m.Name)
		for _, entry := range m.Entries {
			if err := c.checkUnreferencedEntry(ctx, entry, mountRecords[entry.DN]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Compiler) checkUnreferencedEntry(ctx context.Context, entry Entry, record *MountRecord) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("check automount map entry coverage: %w", err)
	}
	if _, err := c.mount(ctx, entry, record, nil); err != nil {
		return err
	}
	if strings.HasPrefix(entry.Key, "/") {
		return c.target(entry.DN, entry.Key)
	}
	return nil
}

func hashCompiledMounts(ctx context.Context, result *Compilation) error {
	slices.SortFunc(result.Mounts, func(a, b Mount) int { return strings.Compare(a.Where, b.Where) })
	ancestors := make(map[string]bool)
	h := sha256.New()
	writeHash(h, "automount-compiler-v1")
	for _, mount := range result.Mounts {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("check compiled mount targets: %w", err)
		}
		if ancestors[mount.Where] {
			return parseError(mount.Source.EntryDN, ErrConflict, "duplicate target", 0)
		}
		if err := checkCompiledAncestors(ctx, mount, ancestors); err != nil {
			return err
		}
		ancestors[mount.Where] = true
		writeHash(h, mount.Where, mount.What, mount.Type, strconv.FormatInt(int64(mount.IdleTimeout), 10), strconv.FormatInt(int64(mount.MountTimeout), 10), strconv.Itoa(len(mount.Options)))
		for _, option := range mount.Options {
			writeHash(h, option.Name, option.Value, strconv.FormatBool(option.HasValue))
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish automount compilation: %w", err)
	}
	copy(result.Hash[:], h.Sum(nil))
	return nil
}

func checkCompiledAncestors(ctx context.Context, mount Mount, ancestors map[string]bool) error {
	for parent := mount.Where; ; {
		end := strings.LastIndexByte(parent, '/')
		if end <= 0 {
			return nil
		}
		parent = parent[:end]
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("check compiled mount ancestors: %w", err)
		}
		if ancestors[parent] {
			return parseError(mount.Source.EntryDN, ErrConflict, "nested automount target", 0)
		}
	}
}

func (c *Compiler) validatedSnapshot(ctx context.Context, snapshot *Snapshot) (*Snapshot, error) {
	p, _ := profile(c.policy.Schema)
	count := len(snapshot.Maps)
	for _, m := range snapshot.Maps {
		count += len(m.Entries)
		if count > MaxObjects {
			return nil, ErrLimit
		}
	}
	if count > MaxObjects {
		return nil, ErrLimit
	}
	root := modelRecord(snapshot.BaseDN, map[string][]string{attrObjectClass: {"organizationalUnit"}, schema.AttrObjectGUID: {string(snapshot.RootGUID[:])}, attrUSNChanged: {"0"}})
	entries := make([]*ldap.Entry, 0, count)
	for _, m := range snapshot.Maps {
		entries = append(entries, modelRecord(m.DN, map[string][]string{attrObjectClass: {p.mapClass}, schema.AttrObjectGUID: {string(m.GUID[:])}, attrUSNChanged: {strconv.FormatUint(m.USN, 10)}, p.mapName: {m.Name}}))
		for _, entry := range m.Entries {
			entries = append(entries, modelRecord(entry.DN, map[string][]string{attrObjectClass: {p.entryClass}, schema.AttrObjectGUID: {string(entry.GUID[:])}, attrUSNChanged: {strconv.FormatUint(entry.USN, 10)}, p.key: {entry.Key}, p.information: {entry.Information}, "nisMapName": {m.Name}}))
		}
	}
	validated, err := decodeSnapshotContext(ctx, c.policy, root, entries)
	if err != nil {
		return nil, err
	}
	if snapshot.Hash != ([32]byte{}) && snapshot.Hash != validated.Hash {
		return nil, sourceFailure(snapshot.BaseDN, ErrSchema)
	}
	validated.SourceHash = snapshot.SourceHash
	return validated, nil
}

func modelRecord(dn string, attributes map[string][]string) *ldap.Entry {
	entry := &ldap.Entry{DN: dn}
	for name, values := range attributes {
		entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: name, Values: values})
	}
	return entry
}
