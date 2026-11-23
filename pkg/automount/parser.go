package automount

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Map processing errors distinguish malformed Sun input from unsupported
// constructs, policy violations, invalid references, and conflicting targets.
var (
	ErrSyntax      = errors.New("invalid Sun map syntax")
	ErrUnsupported = errors.New("unsupported automount construct")
	ErrPolicy      = errors.New("automount policy violation")
	ErrReference   = errors.New("invalid automount map reference")
	ErrConflict    = errors.New("conflicting automount targets")
	ErrCredentials = errors.New("invalid CIFS credential reference")
)

const (
	maxTokens  = 1024
	maxOptions = 128
)

// Token retains byte offsets and escaping independently of Sun quote removal.
// Escaped has one element per decoded byte, including UTF-8 continuation bytes.
type Token struct {
	Text       string
	Raw        string
	Escaped    []bool
	Quotes     []byte
	Start, End int
	Quoted     bool
}

// Option preserves whether an equals sign supplied a value, distinguishing
// an argument-less flag from an explicitly empty value.
type Option struct {
	Name, Value string
	HasValue    bool
}

// MasterRecord holds a parsed map reference and inherited options.
// A nil IdleTimeout means the master entry did not specify an override.
type MasterRecord struct {
	DN          string
	Reference   Token
	Options     []Option
	IdleTimeout *time.Duration
}

// MountRecord holds a single location token and any entry-level mount options.
type MountRecord struct {
	DN       string
	Options  []Option
	Location Token
}

type syntaxError struct {
	kind   error
	reason string
	offset int
}

func (e *syntaxError) Error() string {
	return fmt.Sprintf("%v: %s at byte %d", e.kind, e.reason, e.offset)
}
func (e *syntaxError) Unwrap() error { return e.kind }

func parseError(dn string, kind error, reason string, offset int) error {
	return sourceFailure(dn, &syntaxError{kind, reason, offset})
}

func (t Token) offset(decoded int) int {
	var quote byte
	count := 0
	for i := 0; i < len(t.Raw); i++ {
		ch := t.Raw[i]
		if ch == '\\' {
			i++
		} else if ch == '\'' || ch == '"' {
			if quote == 0 {
				quote = ch
				continue
			}
			if quote == ch {
				quote = 0
				continue
			}
		}
		if count == decoded {
			return t.Start + i
		}
		count++
	}
	return t.End
}

// Lex reads a single LDAP map value, not shell syntax or an autofs map file.
func Lex(dn, value string) ([]Token, error) {
	if len(value) > MaxValueBytes {
		return nil, sourceFailure(dn, ErrLimit)
	}
	if !utf8.ValidString(value) || strings.ContainsFunc(value, invalidRecordRune) {
		return nil, parseError(dn, ErrSyntax, "invalid encoding or control character", 0)
	}
	var tokens []Token
	for i := 0; i < len(value); {
		if value[i] == ' ' || value[i] == '\t' {
			i++
			continue
		}
		if len(tokens) == maxTokens {
			return nil, sourceFailure(dn, ErrLimit)
		}
		t, err := lexToken(dn, value, i)
		if err != nil {
			return nil, err
		}
		if t.Text[0] == '#' && !t.Escaped[0] {
			return nil, parseError(dn, ErrUnsupported, "file comments are not LDAP map records", t.Start)
		}
		tokens = append(tokens, t)
		i = t.End
	}
	if len(tokens) == 0 {
		return nil, parseError(dn, ErrSyntax, "empty map record", 0)
	}
	return tokens, nil
}

func invalidRecordRune(r rune) bool {
	return unicode.IsControl(r) && r != '\t'
}

func lexToken(dn, value string, start int) (Token, error) {
	t := Token{Start: start}
	var decoded []byte
	var quote byte
	i := start
	for ; i < len(value); i++ {
		ch := value[i]
		if quote == 0 && (ch == ' ' || ch == '\t') {
			break
		}
		escaped := ch == '\\'
		switch {
		case escaped:
			if i+1 == len(value) {
				return Token{}, parseError(dn, ErrSyntax, "dangling escape", i)
			}
			i++
			ch = value[i]
		case ch == quote:
			quote = 0
			continue
		case quote == 0 && (ch == '\'' || ch == '"'):
			quote = ch
			t.Quoted = true
			continue
		}
		decoded = append(decoded, ch)
		t.Escaped = append(t.Escaped, escaped)
		t.Quotes = append(t.Quotes, quote)
	}
	if quote != 0 {
		return Token{}, parseError(dn, ErrSyntax, "unterminated quote", start)
	}
	if len(decoded) == 0 {
		return Token{}, parseError(dn, ErrSyntax, "empty token", start)
	}
	t.Text, t.End, t.Raw = string(decoded), i, strings.Clone(value[start:i])
	return t, nil
}

func optionName(value string) bool {
	if value == "" {
		return false
	}
	for i, ch := range value {
		letter := ch >= 'a' && ch <= 'z'
		suffix := i > 0 && (ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.')
		if !letter && !suffix {
			return false
		}
	}
	return true
}

func parseOptions(dn string, token Token, dash bool) ([]Option, error) {
	start := 0
	if dash && strings.HasPrefix(token.Text, "-") {
		start = 1
	}
	var options []Option
	optionEqual := -1
	for end := start; end <= len(token.Text); end++ {
		atEnd := end == len(token.Text)
		if !atEnd && optionEqual < 0 && token.Text[end] == '=' && !token.Escaped[end] {
			optionEqual = end
		}
		if !atEnd && !optionSeparator(token, end, optionEqual) {
			continue
		}
		option, err := parseOption(dn, token, start, end, optionEqual)
		if err != nil {
			return nil, err
		}
		options = append(options, option)
		if len(options) > maxOptions {
			return nil, sourceFailure(dn, ErrLimit)
		}
		start = end + 1
		optionEqual = -1
	}
	return options, nil
}

func optionSeparator(token Token, index, equal int) bool {
	if token.Text[index] != ',' || token.Escaped[index] {
		return false
	}
	return token.Quotes[index] == 0 || equal < 0 || token.Quotes[equal] != 0
}

func parseOption(dn string, token Token, start, end, equal int) (Option, error) {
	if end == start {
		return Option{}, parseError(dn, ErrSyntax, "empty mount option", token.offset(start))
	}
	option := Option{Name: token.Text[start:end]}
	if equal >= 0 {
		option.Name, option.Value, option.HasValue = token.Text[start:equal], token.Text[equal+1:end], true
		if option.Value == "" {
			return Option{}, parseError(dn, ErrSyntax, "empty option value", token.offset(equal))
		}
	}
	if !optionName(option.Name) {
		return Option{}, parseError(dn, ErrSyntax, "invalid option name", token.offset(start))
	}
	lower := strings.ToLower(option.Name)
	if containsOption(lower, "password", "passwd", "pass", "pwd", "password2", "passwd2", "pass2") {
		return Option{}, parseError(dn, ErrPolicy, "embedded passwords are forbidden; provision a credential file", token.offset(start))
	}
	for i := equal + 1; equal >= 0 && i < end; i++ {
		if strings.ContainsAny(token.Text[i:i+1], "$`") && !token.Escaped[i] {
			return Option{}, parseError(dn, ErrUnsupported, "variable or executable option expansion", token.offset(i))
		}
	}
	if err := validateOptionKind(dn, lower, option, token, start); err != nil {
		return Option{}, err
	}
	return option, nil
}

func validateOptionKind(dn, lower string, option Option, token Token, start int) error {
	if strings.HasPrefix(lower, "x-systemd.") || strings.HasPrefix(lower, "x-mount.") ||
		strings.HasPrefix(lower, "x-autofs.") || strings.HasPrefix(lower, "x-") ||
		containsOption(lower, "user", "users", "owner", "group", "auto", "noauto", "nofail", "_netdev",
			"strict", "browse", "nobrowse", "ghost", "nobind", "symlink", "strictexpire", "timeout", "use-weight-only", "use-random-multimount", "weight", "weighted", "random",
			"rbind", "move", "remount", "shared", "rshared", "slave", "rslave", "private", "rprivate", "unbindable", "runbindable",
			"offset", "bg", "helper", "uhelper", "loop", "sizelimit", "encryption", "comment", "sloppy") {
		return parseError(dn, ErrUnsupported, "option requires autofs, fstab or lifecycle semantics", token.offset(start))
	}
	if lower == "fstype" && (!option.HasValue || !containsOption(option.Value, "nfs", "nfs4", "cifs", "ext4", "xfs", "btrfs", "iso9660", "none")) {
		return parseError(dn, ErrUnsupported, "filesystem type is not implemented", token.offset(start))
	}
	if containsOption(lower, "ro", "rw", "suid", "nosuid", "dev", "nodev", "exec", "noexec", "sync", "async", "bind", "hard", "soft", "intr", "nointr") && option.HasValue {
		return parseError(dn, ErrSyntax, "flag option cannot have a value", token.offset(start))
	}
	return nil
}

func containsOption(value string, names ...string) bool {
	for _, name := range names {
		if value == name {
			return true
		}
	}
	return false
}

// ParseMaster parses a Sun master entry's map reference and options.
// It accepts --timeout=SECONDS from 0 to 86400 and leaves reference resolution
// to the compiler.
func ParseMaster(dn, value string) (*MasterRecord, error) {
	tokens, err := Lex(dn, value)
	if err != nil {
		return nil, err
	}
	record := &MasterRecord{DN: dn, Reference: tokens[0]}
	for _, token := range tokens[1:] {
		switch {
		case token.Text == "--timeout":
			return nil, parseError(dn, ErrSyntax, "timeout requires =SECONDS", token.Start)
		case token.Text == "-r" || token.Text == "-w" || token.Text == "-t" || strings.HasPrefix(token.Text, "-t="):
			return nil, parseError(dn, ErrUnsupported, "untranslated short master-map option", token.Start)
		case strings.HasPrefix(token.Text, "--timeout="):
			timeout, err := parseMasterTimeout(dn, token)
			if err != nil {
				return nil, err
			}
			record.IdleTimeout = &timeout
			continue
		case strings.HasPrefix(token.Text, "--") || strings.HasPrefix(token.Text, "-D"):
			return nil, parseError(dn, ErrUnsupported, "untranslated master-map option", token.Start)
		}
		options, err := parseOptions(dn, token, true)
		if err != nil {
			return nil, err
		}
		record.Options = append(record.Options, options...)
		if len(record.Options) > maxOptions {
			return nil, sourceFailure(dn, ErrLimit)
		}
	}
	return record, nil
}

func parseMasterTimeout(dn string, token Token) (time.Duration, error) {
	value := strings.TrimPrefix(token.Text, "--timeout=")
	if value == "" {
		return 0, parseError(dn, ErrSyntax, "missing timeout seconds", token.Start)
	}
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return 0, parseError(dn, ErrSyntax, "timeout must be nonnegative decimal seconds", token.Start)
		}
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil || seconds > 86400 {
		return 0, parseError(dn, ErrPolicy, "timeout must be between zero and 86400 seconds", token.Start)
	}
	return time.Duration(seconds) * time.Second, nil
}

// ParseMount parses optional leading mount options and one location token.
// It rejects multiple locations and offsets without resolving the location.
func ParseMount(dn, value string) (*MountRecord, error) {
	tokens, err := Lex(dn, value)
	if err != nil {
		return nil, err
	}
	record := &MountRecord{DN: dn}
	if len(tokens[0].Text) > 0 && tokens[0].Text[0] == '-' && !tokens[0].Escaped[0] {
		if strings.HasPrefix(tokens[0].Text, "--") || strings.HasPrefix(tokens[0].Text, "-D") {
			return nil, parseError(dn, ErrUnsupported, "untranslated entry-map option", tokens[0].Start)
		}
		record.Options, err = parseOptions(dn, tokens[0], true)
		if err != nil {
			return nil, err
		}
		tokens = tokens[1:]
	}
	if len(tokens) == 0 {
		return nil, parseError(dn, ErrSyntax, "missing mount location", len(value))
	}
	if len(tokens) != 1 {
		return nil, parseError(dn, ErrUnsupported, "multiple locations, offsets or file comments", tokens[1].Start)
	}
	record.Location = tokens[0]
	return record, nil
}
