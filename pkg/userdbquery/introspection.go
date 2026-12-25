package userdbquery

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func coreReply(request *protocol.UserDBRequest) ([]byte, error) {
	method := strings.TrimPrefix(request.Method, protocol.UserDBCoreInterface+".")
	if method != methodGetInfo && method != methodGetInterfaceDescription {
		return errorReply(&wireError{protocol.UserDBCoreInterface + ".MethodNotFound", "method", request.Method})
	}
	keys := make([]string, 0, len(request.Parameters))
	for key := range request.Parameters {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if method != methodGetInterfaceDescription || key != paramInterface {
			return errorReply(invalidParameter(key))
		}
	}
	var parameters any
	if method == methodGetInfo {
		parameters = struct {
			Vendor     string   `json:"vendor"`
			Product    string   `json:"product"`
			Version    string   `json:"version"`
			URL        string   `json:"url"`
			Interfaces []string `json:"interfaces"`
		}{
			"adbind", "adbind read-only userdb provider", "", "https://github.com/otuschhoff/adbind",
			[]string{protocol.UserDBInterface, protocol.UserDBCoreInterface},
		}
	} else {
		var name string
		raw, ok := request.Parameters[paramInterface]
		if !ok || json.Unmarshal(raw, &name) != nil || name == "" || !protocol.UserDBValidText(name) {
			return errorReply(invalidParameter(paramInterface))
		}
		var description string
		switch name {
		case protocol.UserDBInterface:
			description = protocol.UserDBInterfaceDescription
		case protocol.UserDBCoreInterface:
			description = protocol.UserDBCoreInterfaceDescription
		default:
			return errorReply(&wireError{protocol.UserDBCoreInterface + ".InterfaceNotFound", paramInterface, name})
		}
		parameters = struct {
			Description string `json:"description"`
		}{description}
	}
	body, err := json.Marshal(struct {
		Parameters any `json:"parameters"`
	}{parameters})
	if err != nil {
		return nil, fmt.Errorf("encode userdb introspection parameters: %w", err)
	}
	return append(body, 0), nil
}
