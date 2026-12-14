package kerberos

import (
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/internal/sspi"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// MetadataProvenance identifies the source of an available metadata value.
type MetadataProvenance string

// Sources of available metadata values.
const (
	MetadataTicket          MetadataProvenance = "service_ticket"
	MetadataCredential      MetadataProvenance = "selected_credential"
	MetadataAuthTime        MetadataProvenance = "auth_time_fallback"
	MetadataNormalizedStart MetadataProvenance = "start_time_or_auth_time"
	MetadataEnctypeRegistry MetadataProvenance = "enctype_registry"
	MetadataSSPIContext     MetadataProvenance = "sspi_context"
)

// MetadataReason explains why a metadata value is unavailable.
type MetadataReason string

// Reasons a metadata value may be unavailable.
const (
	MetadataNotProvided    MetadataReason = "not_provided"
	MetadataNotPresent     MetadataReason = "not_present"
	MetadataNotRetained    MetadataReason = "not_retained"
	MetadataUnknownEnctype MetadataReason = "unknown_enctype"
	MetadataUnknownKeySize MetadataReason = "unknown_nominal_key_size"
	MetadataOSUnavailable  MetadataReason = "os_managed_ticket_unavailable"
	MetadataNotEstablished MetadataReason = "context_not_established"
	MetadataUnsupported    MetadataReason = "provider_unsupported"
	MetadataNoContext      MetadataReason = "no_context"
	MetadataNotApplicable  MetadataReason = "not_applicable"
)

// MetadataField is a detached value. Only Value with Available=true is evidence.
// Reason explains an unavailable value; provenance never implies authentication
// succeeded or that a borrowed FILE cache was independently authenticated.
type MetadataField[T any] struct {
	Value      T
	Available  bool
	Provenance MetadataProvenance
	Reason     MetadataReason
}

// EnctypeStrength classifies a Kerberos encryption type for security reporting
// without exposing gokrb5 etype constants.
type EnctypeStrength string

// Encryption type strength categories.
const (
	// EnctypeStrengthUnknown indicates an unavailable or unrecognized enctype.
	EnctypeStrengthUnknown EnctypeStrength = "unknown"
	// EnctypeStrengthModern indicates a modern AEAD/CTS enctype (AES-128, AES-256, Camellia-128, Camellia-256).
	EnctypeStrengthModern EnctypeStrength = "modern"
	// EnctypeStrengthLegacy indicates a legacy or deprecated enctype (DES, 3DES, RC4-HMAC).
	EnctypeStrengthLegacy EnctypeStrength = "legacy"
)

// EnctypeMetadata describes a Kerberos encryption type without exposing key material.
type EnctypeMetadata struct {
	ID             MetadataField[int32]
	Name           MetadataField[string]
	NominalKeyBits MetadataField[int]
}

// Strength returns the security strength classification of e. When e.ID is not
// available, it returns [EnctypeStrengthUnknown].
func (e EnctypeMetadata) Strength() EnctypeStrength {
	if !e.ID.Available {
		return EnctypeStrengthUnknown
	}
	return ClassifyEnctype(e.ID.Value)
}

// ClassifyEnctype classifies a Kerberos IANA encryption type ID into modern
// (AES/Camellia), legacy (DES/3DES/RC4), or unknown.
func ClassifyEnctype(id int32) EnctypeStrength {
	switch id {
	case etypeid.AES128_CTS_HMAC_SHA1_96,
		etypeid.AES256_CTS_HMAC_SHA1_96,
		etypeid.AES128_CTS_HMAC_SHA256_128,
		etypeid.AES256_CTS_HMAC_SHA384_192,
		etypeid.CAMELLIA128_CTS_CMAC,
		etypeid.CAMELLIA256_CTS_CMAC:
		return EnctypeStrengthModern
	case etypeid.DES_CBC_CRC,
		etypeid.DES_CBC_MD4,
		etypeid.DES_CBC_MD5,
		etypeid.DES_CBC_RAW,
		etypeid.DES_HMAC_SHA1,
		etypeid.DES3_CBC_MD5,
		etypeid.DES3_CBC_RAW,
		etypeid.DES3_CBC_SHA1,
		etypeid.DES_EDE3_CBC_ENV_OID,
		etypeid.DES3_CBC_SHA1_KD,
		etypeid.RC4_HMAC,
		etypeid.RC4_HMAC_EXP:
		return EnctypeStrengthLegacy
	default:
		return EnctypeStrengthUnknown
	}
}

// ContextMetadata describes SSPI context attributes, not ticket validity or the
// ticket's session key. AlgorithmID is a Windows ALG_ID, not a Kerberos enctype.
type ContextMetadata struct {
	ValidFrom   MetadataField[time.Time]
	Expires     MetadataField[time.Time]
	AlgorithmID MetadataField[uint32]
	Name        MetadataField[string]
	KeyBits     MetadataField[int]
}

// TicketMetadata never contains key bytes, tickets, tokens or cache contents.
// StartTime is the unambiguously retained start; ValidFrom is effective validity.
// SessionKey describes the ticket key, not later initiator/acceptor subkeys.
type TicketMetadata struct {
	Service          MetadataField[string]
	Realm            MetadataField[string]
	TicketEncryption EnctypeMetadata
	SessionKey       EnctypeMetadata
	AuthTime         MetadataField[time.Time]
	StartTime        MetadataField[time.Time]
	ValidFrom        MetadataField[time.Time]
	EndTime          MetadataField[time.Time]
	RenewUntil       MetadataField[time.Time]
	Context          ContextMetadata
}

// TicketStrengthAssessment summarizes the classical key strength of a Kerberos
// service ticket's ticket-encryption and session-key enctypes.
type TicketStrengthAssessment struct {
	TicketBits     int
	SessionKeyBits int
	OverallBits    int
}

// HasSSPIContext reports whether metadata carries Windows SSPI context
// attributes or indicates OS-managed ticket metadata unavailability.
func (m TicketMetadata) HasSSPIContext() bool {
	return m.TicketEncryption.ID.Reason == MetadataOSUnavailable ||
		m.Context.ValidFrom.Available || m.Context.Expires.Available ||
		m.Context.Name.Available || m.Context.AlgorithmID.Available
}

// AssessStrength computes the classical key strength in bits for modern
// (AES/Camellia) ticket and session-key enctypes. Legacy or unavailable
// enctypes receive 0 bits.
func (m TicketMetadata) AssessStrength() TicketStrengthAssessment {
	ticketBits := modernEnctypeBits(m.TicketEncryption)
	sessionBits := modernEnctypeBits(m.SessionKey)
	overall := 0
	if ticketBits > 0 && sessionBits > 0 {
		overall = min(ticketBits, sessionBits)
	}
	return TicketStrengthAssessment{
		TicketBits:     ticketBits,
		SessionKeyBits: sessionBits,
		OverallBits:    overall,
	}
}

func modernEnctypeBits(e EnctypeMetadata) int {
	if e.Strength() != EnctypeStrengthModern || !e.NominalKeyBits.Available || e.NominalKeyBits.Value <= 0 {
		return 0
	}
	return e.NominalKeyBits.Value
}

// TicketMetadataProvider is optional. SecurityContext's mandatory method set is
// unchanged, so application-owned implementations need not provide diagnostics.
// Implementations must return concurrent-safe snapshots without I/O or changing
// authentication state, and must not expose any secret material.
type TicketMetadataProvider interface {
	TicketMetadata() TicketMetadata
}

// SecurityContextTicketMetadata reads the actual context's retained snapshot.
// It performs no authentication, acquisition, file reads or network work.
func SecurityContextTicketMetadata(value SecurityContext) TicketMetadata {
	if value == nil {
		return unavailableMetadata(MetadataNoContext)
	}
	if provider, ok := value.(TicketMetadataProvider); ok {
		return provider.TicketMetadata()
	}
	return unavailableMetadata(MetadataUnsupported)
}

// Metadata returns a caller-owned copy of the ticket's diagnostic snapshot.
// Externally constructed Ticket values have explicitly unavailable metadata.
func (ticket Ticket) Metadata() TicketMetadata {
	if ticket.metadata.Service.Available || ticket.metadata.Service.Reason != "" {
		return ticket.metadata
	}
	return unavailableMetadata(MetadataNotProvided)
}

type metadataContext struct {
	SecurityContext
	metadata TicketMetadata
}

func (value *metadataContext) TicketMetadata() TicketMetadata {
	if value == nil {
		return unavailableMetadata(MetadataNoContext)
	}
	return value.metadata
}

func available[T any](value T, provenance MetadataProvenance) MetadataField[T] {
	return MetadataField[T]{Value: value, Available: true, Provenance: provenance}
}

func unavailable[T any](reason MetadataReason) MetadataField[T] {
	return MetadataField[T]{Reason: reason}
}

func unavailableEnctype(reason MetadataReason) EnctypeMetadata {
	return EnctypeMetadata{ID: unavailable[int32](reason), Name: unavailable[string](reason), NominalKeyBits: unavailable[int](reason)}
}

func unavailableContext(reason MetadataReason) ContextMetadata {
	return ContextMetadata{
		ValidFrom: unavailable[time.Time](reason), Expires: unavailable[time.Time](reason),
		AlgorithmID: unavailable[uint32](reason), Name: unavailable[string](reason), KeyBits: unavailable[int](reason),
	}
}

func unavailableMetadata(reason MetadataReason) TicketMetadata {
	return TicketMetadata{
		Service: unavailable[string](reason), Realm: unavailable[string](reason),
		TicketEncryption: unavailableEnctype(reason), SessionKey: unavailableEnctype(reason),
		AuthTime: unavailable[time.Time](reason), StartTime: unavailable[time.Time](reason),
		ValidFrom: unavailable[time.Time](reason), EndTime: unavailable[time.Time](reason),
		RenewUntil: unavailable[time.Time](reason), Context: unavailableContext(reason),
	}
}

const (
	bitsPerByte   = 8
	keyBitsDES    = 64
	keyBitsRC4    = 128
	keyBits3DES   = 192
	keyBitsAES256 = 256
)

func enctypeMetadata(id int32, provenance MetadataProvenance) EnctypeMetadata {
	result := unavailableEnctype(MetadataUnknownEnctype)
	result.ID = available(id, provenance)
	if name, ok := etypeid.LookupByID(id); ok {
		result.Name = available(name, MetadataEnctypeRegistry)
		result.NominalKeyBits = unavailable[int](MetadataUnknownKeySize)
	}
	if kind, err := crypto.GetEtype(id); err == nil {
		result.NominalKeyBits = available(kind.GetKeyByteSize()*bitsPerByte, MetadataEnctypeRegistry)
	} else {
		switch id {
		case etypeid.DES_CBC_CRC, etypeid.DES_CBC_MD4, etypeid.DES_CBC_MD5, etypeid.DES_CBC_RAW, etypeid.DES_HMAC_SHA1:
			result.NominalKeyBits = available(keyBitsDES, MetadataEnctypeRegistry)
		case etypeid.DES3_CBC_MD5, etypeid.DES3_CBC_RAW, etypeid.DES3_CBC_SHA1, etypeid.DES_EDE3_CBC_ENV_OID, etypeid.DES3_CBC_SHA1_KD:
			result.NominalKeyBits = available(keyBits3DES, MetadataEnctypeRegistry)
		case etypeid.RC4_HMAC_EXP, etypeid.CAMELLIA128_CTS_CMAC:
			result.NominalKeyBits = available(keyBitsRC4, MetadataEnctypeRegistry)
		case etypeid.CAMELLIA256_CTS_CMAC:
			result.NominalKeyBits = available(keyBitsAES256, MetadataEnctypeRegistry)
		}
	}
	return result
}

func metadataTime(value time.Time) MetadataField[time.Time] {
	if value.IsZero() || value.Equal(time.Unix(0, 0)) {
		return unavailable[time.Time](MetadataNotPresent)
	}
	return available(value.UTC(), MetadataCredential)
}

func softwareTicketMetadata(ticket messages.Ticket, key types.EncryptionKey, details credential.ServiceTicketDetails) TicketMetadata {
	result := unavailableMetadata(MetadataNotRetained)
	result.Service = available(strings.Join(ticket.SName.NameString, "/"), MetadataTicket)
	result.Realm = available(ticket.Realm, MetadataTicket)
	result.TicketEncryption = enctypeMetadata(ticket.EncPart.EType, MetadataTicket)
	result.SessionKey = enctypeMetadata(key.KeyType, MetadataCredential)
	result.Context = unavailableContext(MetadataNotApplicable)
	if !details.Available {
		return result
	}
	result.AuthTime, result.EndTime, result.RenewUntil = metadataTime(details.AuthTime), metadataTime(details.EndTime), metadataTime(details.RenewUntil)
	result.StartTime = metadataTime(details.StartTime)
	result.ValidFrom = result.StartTime
	if !result.StartTime.Available && result.AuthTime.Available {
		result.ValidFrom = available(result.AuthTime.Value, MetadataAuthTime)
	} else if result.StartTime.Available && result.AuthTime.Available && details.StartTime.Equal(details.AuthTime) {
		// The dependency normalizes omitted KDC StartTime to AuthTime; equality
		// cannot prove whether the original optional field was present.
		result.StartTime = unavailable[time.Time](MetadataNotRetained)
		result.ValidFrom = available(details.StartTime.UTC(), MetadataNormalizedStart)
	}
	return result
}

func nativeTicketMetadata(value sspi.Metadata) TicketMetadata {
	result := unavailableMetadata(MetadataOSUnavailable)
	if !value.Established {
		result.Service = unavailable[string](MetadataNotEstablished)
		result.Realm = unavailable[string](MetadataNotEstablished)
		result.Context = unavailableContext(MetadataNotEstablished)
		return result
	}
	service, realm, hasRealm := strings.Cut(value.Server, "@")
	result.Service = available(service, MetadataSSPIContext)
	if hasRealm && realm != "" {
		result.Realm = available(realm, MetadataSSPIContext)
	}
	result.Context = unavailableContext(MetadataNotProvided)
	if !value.Starts.IsZero() {
		result.Context.ValidFrom = available(value.Starts.UTC(), MetadataSSPIContext)
	}
	if !value.Expires.IsZero() {
		result.Context.Expires = available(value.Expires.UTC(), MetadataSSPIContext)
	}
	if value.Algorithm != 0 {
		result.Context.AlgorithmID = available(value.Algorithm, MetadataSSPIContext)
	}
	if value.EncryptionName != "" {
		result.Context.Name = available(value.EncryptionName, MetadataSSPIContext)
	}
	if value.KeyBits != 0 {
		result.Context.KeyBits = available(int(value.KeyBits), MetadataSSPIContext)
	}
	return result
}
