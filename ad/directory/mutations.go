package directory

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/syntax"
)

const (
	attrLockoutTime         = "lockoutTime"
	attrAccountExpires      = "accountExpires"
	attrPwdLastSet          = "pwdLastSet"
	attrUnicodePwd          = "unicodePwd"
	maxCNBytes              = 256
	maxPasswordResetChanges = 4
)

// PasswordResetOptions controls optional atomic side effects applied alongside
// unicodePwd in [ResetUserPassword].
type PasswordResetOptions struct {
	// Enable clears ACCOUNTDISABLE from CurrentUAC and writes userAccountControl.
	Enable     bool
	CurrentUAC uint32
	// Unlock sets lockoutTime=0 in the same modify request.
	Unlock bool
	// MustChange sets pwdLastSet=0 so the user must change password at next logon.
	MustChange bool
}

// MoveObject moves objectDN under targetParentDN via LDAP ModifyDN
// (deleteOldRDN=true), preserving the leaf RDN's escaped characters and
// verifying both DNs share the same domain naming context (DC=... tail).
// Returns the resulting destination DN.
func MoveObject(ctx context.Context, mutator Mutator, objectDN, targetParentDN string) (string, error) {
	if ctx == nil || mutator == nil {
		return "", fmt.Errorf("move object: %w: context and mutator required", ErrMalformed)
	}
	if err := validateDirectoryDN(objectDN); err != nil {
		return "", fmt.Errorf("move object source dn: %w", err)
	}
	if err := validateDirectoryDN(targetParentDN); err != nil {
		return "", fmt.Errorf("move object target parent dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("start move object: %w", err)
	}

	parsedObj, err := adldap.ParseDN(objectDN)
	if err != nil {
		return "", fmt.Errorf("parse source dn: %w", err)
	}
	parsedTarget, err := adldap.ParseDN(targetParentDN)
	if err != nil {
		return "", fmt.Errorf("parse target parent dn: %w", err)
	}
	if len(parsedObj.RDNs()) <= 1 || parsedObj.EqualOrAncestorOf(parsedTarget) {
		return "", fmt.Errorf("move object: %w: cannot move root object or move object into itself or a descendant", ErrMalformed)
	}
	if !sameDomainTail(parsedObj.RDNs(), parsedTarget.RDNs()) {
		return "", fmt.Errorf("move object: %w: target parent is outside the object's domain naming context", ErrMalformed)
	}

	leafRDN := adldap.FormatRDNs(parsedObj.RDNs()[:1])
	req := adldap.MutationRequest{
		Operation:    adldap.MutationModifyDN,
		DN:           objectDN,
		NewRDN:       leafRDN,
		DeleteOldRDN: true,
		NewSuperior:  targetParentDN,
	}
	if _, err := mutator.Mutate(ctx, req); err != nil {
		return "", fmt.Errorf("move object %q to %q: %w", objectDN, targetParentDN, err)
	}
	return leafRDN + "," + targetParentDN, nil
}

// RenameGroup updates sAMAccountName (when newSAMAccountName is non-empty) and
// renames groupDN's RDN to CN=<newCN> via LDAP ModifyDN (deleteOldRDN=true).
// Returns the resulting DN.
func RenameGroup(ctx context.Context, mutator Mutator, groupDN, newCN, newSAMAccountName string) (string, error) {
	if ctx == nil || mutator == nil {
		return "", fmt.Errorf("rename group: %w: context and mutator required", ErrMalformed)
	}
	if err := validateDirectoryDN(groupDN); err != nil {
		return "", fmt.Errorf("rename group dn: %w", err)
	}
	if !validRDNValue(newCN) {
		return "", fmt.Errorf("rename group new CN: %w", ErrMalformed)
	}
	if newSAMAccountName != "" && !validRDNValue(newSAMAccountName) {
		return "", fmt.Errorf("rename group sAMAccountName: %w", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("start rename group: %w", err)
	}

	parentDN, err := adldap.ParentDN(groupDN)
	if err != nil || parentDN == "" {
		return "", fmt.Errorf("rename group parent dn: %w", ErrMalformed)
	}

	if newSAMAccountName != "" {
		modReq := adldap.MutationRequest{
			Operation: adldap.MutationModify,
			DN:        groupDN,
			Changes: []adldap.MutationChange{
				{
					Operation: adldap.MutationReplaceValues,
					Attribute: adldap.Attribute{
						Name:   schema.AttrSAMAccountName,
						Values: [][]byte{[]byte(newSAMAccountName)},
					},
				},
			},
		}
		if _, err := mutator.Mutate(ctx, modReq); err != nil {
			return "", fmt.Errorf("update group sAMAccountName: %w", err)
		}
	}

	newRDN := "CN=" + adldap.EscapeDNValue(newCN)
	dnReq := adldap.MutationRequest{
		Operation:    adldap.MutationModifyDN,
		DN:           groupDN,
		NewRDN:       newRDN,
		DeleteOldRDN: true,
	}
	if _, err := mutator.Mutate(ctx, dnReq); err != nil {
		return "", fmt.Errorf("rename group %q: %w", groupDN, err)
	}
	return newRDN + "," + parentDN, nil
}

// SetUserAccountState enables or disables userDN by clearing or setting
// [syntax.UACAccountDisable] on currentUAC and writing userAccountControl.
// Returns the updated UAC bitmask.
func SetUserAccountState(
	ctx context.Context,
	mutator Mutator,
	userDN string,
	currentUAC uint32,
	enabled bool,
) (uint32, error) {
	if ctx == nil || mutator == nil {
		return 0, fmt.Errorf("set user account state: %w: context and mutator required", ErrMalformed)
	}
	if err := validateDirectoryDN(userDN); err != nil {
		return 0, fmt.Errorf("set user account state dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("start set user account state: %w", err)
	}

	var newUAC uint32
	if enabled {
		newUAC = currentUAC &^ syntax.UACAccountDisable
	} else {
		newUAC = currentUAC | syntax.UACAccountDisable
	}
	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        userDN,
		Changes: []adldap.MutationChange{
			replaceTextChange(schema.AttrUserAccountControl, strconv.FormatUint(uint64(newUAC), decimalBase)),
		},
	}
	if _, err := mutator.Mutate(ctx, req); err != nil {
		return 0, fmt.Errorf("set userAccountControl on %q: %w", userDN, err)
	}
	return newUAC, nil
}

// UnlockUser clears an account lockout on userDN by replacing lockoutTime with "0".
func UnlockUser(ctx context.Context, mutator Mutator, userDN string) error {
	if ctx == nil || mutator == nil {
		return fmt.Errorf("unlock user: %w: context and mutator required", ErrMalformed)
	}
	if err := validateDirectoryDN(userDN); err != nil {
		return fmt.Errorf("unlock user dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start unlock user: %w", err)
	}
	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        userDN,
		Changes: []adldap.MutationChange{
			replaceTextChange(attrLockoutTime, "0"),
		},
	}
	if _, err := mutator.Mutate(ctx, req); err != nil {
		return fmt.Errorf("unlock user %q: %w", userDN, err)
	}
	return nil
}

// SetUserAccountExpiry sets accountExpires on userDN to the Windows FILETIME
// representation of *expires, or "0" (never expires) when expires is nil or zero.
func SetUserAccountExpiry(ctx context.Context, mutator Mutator, userDN string, expires *time.Time) error {
	if ctx == nil || mutator == nil {
		return fmt.Errorf("set user expiry: %w: context and mutator required", ErrMalformed)
	}
	if err := validateDirectoryDN(userDN); err != nil {
		return fmt.Errorf("set user expiry dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start set user expiry: %w", err)
	}
	raw := "0"
	if expires != nil && !expires.IsZero() {
		raw = syntax.FormatFileTime(*expires)
	}
	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        userDN,
		Changes: []adldap.MutationChange{
			replaceTextChange(attrAccountExpires, raw),
		},
	}
	if _, err := mutator.Mutate(ctx, req); err != nil {
		return fmt.Errorf("set accountExpires on %q: %w", userDN, err)
	}
	return nil
}

// ResetUserPassword encodes password as UTF-16LE unicodePwd via
// [syntax.EncodeUnicodePwd], zeroes the encoded buffer before returning, and
// atomically applies any requested enable/unlock/must-change options in a
// single LDAP Modify request.
func ResetUserPassword(
	ctx context.Context,
	mutator Mutator,
	userDN string,
	password []byte,
	opts PasswordResetOptions,
) error {
	if ctx == nil || mutator == nil {
		return fmt.Errorf("reset user password: %w: context and mutator required", ErrMalformed)
	}
	if err := validateDirectoryDN(userDN); err != nil {
		return fmt.Errorf("reset user password dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start reset user password: %w", err)
	}
	if opts.Enable && opts.CurrentUAC == 0 {
		return fmt.Errorf("reset user password: %w: Enable requires non-zero CurrentUAC", ErrMalformed)
	}
	encoded, err := syntax.EncodeUnicodePwd(password)
	if err != nil {
		return fmt.Errorf("encode unicodePwd: %w", err)
	}
	defer clear(encoded)

	changes := make([]adldap.MutationChange, 0, maxPasswordResetChanges)
	changes = append(changes, adldap.MutationChange{
		Operation: adldap.MutationReplaceValues,
		Attribute: adldap.Attribute{
			Name:   attrUnicodePwd,
			Values: [][]byte{encoded},
		},
	})
	if opts.Enable {
		enabledUAC := opts.CurrentUAC &^ syntax.UACAccountDisable
		changes = append(changes, replaceTextChange(schema.AttrUserAccountControl, strconv.FormatUint(uint64(enabledUAC), decimalBase)))
	}
	if opts.Unlock {
		changes = append(changes, replaceTextChange(attrLockoutTime, "0"))
	}
	if opts.MustChange {
		changes = append(changes, replaceTextChange(attrPwdLastSet, "0"))
	}

	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        userDN,
		Changes:   changes,
	}
	if _, err := mutator.Mutate(ctx, req); err != nil {
		return fmt.Errorf("reset password on %q: %w", userDN, err)
	}
	return nil
}

func replaceTextChange(attr, value string) adldap.MutationChange {
	return adldap.MutationChange{
		Operation: adldap.MutationReplaceValues,
		Attribute: adldap.Attribute{
			Name:   attr,
			Values: [][]byte{[]byte(value)},
		},
	}
}

func validRDNValue(value string) bool {
	return value != "" && len(value) <= maxCNBytes && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

func sameDomainTail(a, b []adldap.RelativeDN) bool {
	tailA := dcSuffix(a)
	tailB := dcSuffix(b)
	if len(tailA) == 0 || len(tailA) != len(tailB) {
		return false
	}
	for i := range tailA {
		if !strings.EqualFold(tailA[i], tailB[i]) {
			return false
		}
	}
	return true
}

func dcSuffix(rdns []adldap.RelativeDN) []string {
	start := len(rdns)
	for i, rdn := range slices.Backward(rdns) {
		if len(rdn.Attributes) != 1 || !strings.EqualFold(rdn.Attributes[0].Type, "dc") {
			break
		}
		start = i
	}
	out := make([]string, 0, len(rdns)-start)
	for i := start; i < len(rdns); i++ {
		out = append(out, rdns[i].Attributes[0].Value)
	}
	return out
}
