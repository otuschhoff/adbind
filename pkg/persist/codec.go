package persist

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

const maxCBORNestedLevels = 16

//nolint:gochecknoglobals // Immutable, concurrent-safe mode shared across stores.
var cacheEncoder = func() cbor.EncMode {
	mode, err := (cbor.EncOptions{
		Time: cbor.TimeRFC3339Nano,
		// LDAP projections can carry raw octets in Go strings.
		String: cbor.StringToByteString,
	}).EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

//nolint:gochecknoglobals // Immutable, concurrent-safe mode shared across stores.
var cacheDecoder = func() cbor.DecMode {
	mode, err := (cbor.DecOptions{
		ByteStringToString: cbor.ByteStringToStringAllowed,
		ByteStringToTime:   cbor.ByteStringToTimeAllowed,
		DupMapKey:          cbor.DupMapKeyEnforcedAPF,
		IndefLength:        cbor.IndefLengthForbidden,
		MaxNestedLevels:    maxCBORNestedLevels,
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

func marshalCacheRecord(value any) ([]byte, error) {
	body, err := cacheEncoder.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("marshal CBOR payload: %w", err)
	}
	// Do not commit records that exceed the reader's structural limits.
	if err := cacheDecoder.Wellformed(body); err != nil {
		return nil, fmt.Errorf("check encoded cache record: %w", err)
	}
	return body, nil
}
