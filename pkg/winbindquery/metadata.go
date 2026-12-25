package winbindquery

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func (r *Responder) metadata(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	switch command {
	case protocol.CmdNameDomainName, protocol.CmdNameNetBIOSName:
		var name string
		var err error
		if command == protocol.CmdNameDomainName {
			name, err = service.NetbiosName(ctx, request.Domain)
		} else {
			name, err = service.ComputerName(ctx, request.Domain)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read winbind domain name: %w", err)
		}
		data := make([]byte, fstringSize)
		return data, nil, putString(data, name)
	case protocol.CmdNameDomainInfo:
		info, err := service.DomainDetails(ctx, request.Domain)
		if err != nil {
			return nil, nil, fmt.Errorf("read winbind domain properties: %w", err)
		}
		return nativeDomainInfoReply(info)
	case protocol.CmdNameGetDCName:
		info, err := service.Controller(ctx, request.Domain)
		if err != nil {
			return nil, nil, fmt.Errorf("read winbind domain controller: %w", err)
		}
		data := make([]byte, fstringSize)
		return data, nil, putString(data, info.Hostname)
	case protocol.CmdNameDSGetDCName:
		return nativeController(ctx, service, request)
	}
	return nil, nil, queryError(identityquery.Unsupported, "unsupported native metadata query")
}

func nativeDomainInfoReply(info identityquery.DomainDetails) ([]byte, []byte, error) {
	data := make([]byte, 3*fstringSize+3)
	for i, value := range [...]string{info.NetbiosName, info.DNSName, info.SID} {
		if err := putString(data[i*fstringSize:(i+1)*fstringSize], value); err != nil {
			return nil, nil, err
		}
	}
	flags := data[3*fstringSize:]
	for i, value := range [...]bool{info.NativeMode, info.ActiveDirectory, info.Primary} {
		if value {
			flags[i] = 1
		}
	}
	return data, nil, nil
}

const (
	dsDirectoryRequired = 0x10
	dsIPRequired        = 0x200
	dsIsFlatName        = 0x10000
	dsIsDNSName         = 0x20000
	dsReturnDNSName     = 0x40000000
	dsObservedFlags     = 0xe0000018 // LDAP/DS and DNS controller/domain/forest names.
	dsInetAddress       = 1          // MS-NRPC §2.2.1.2.1 DS_INET_ADDRESS (also used for IPv6).

	// Samba winbind_struct_protocol.h struct winbindd_response.data.dsgetdcname layout.
	dsInfoDCUncOffset    = 0
	dsInfoDCAddrOffset   = 256
	dsInfoAddrTypeOffset = 512
	dsInfoGUIDOffset     = 516
	dsInfoDomainOffset   = 772
	dsInfoForestOffset   = 1028
	dsInfoFlagsOffset    = 1284
	dsInfoDCSiteOffset   = 1288
	dsInfoReplySize      = 7*fstringSize + 8
)

func nativeDCFlags(request *protocol.NativeWinbindRequest) (uint32, error) {
	flags := binary.LittleEndian.Uint32(request.Data[3*fstringSize:])
	if request.Flags != 0 {
		if flags != 0 && flags != request.Flags {
			return 0, queryError(identityquery.InvalidRequest, "conflicting DC request flag locations")
		}
		flags = request.Flags
	}
	if flags & ^uint32(dsDirectoryRequired|dsIPRequired|dsIsFlatName|dsIsDNSName|dsReturnDNSName) != 0 ||
		flags&(dsIsFlatName|dsIsDNSName) == dsIsFlatName|dsIsDNSName {
		return 0, queryError(identityquery.Unsupported, "requested DC discovery semantics are unavailable")
	}
	return flags, nil
}

func nativeController(ctx context.Context, service *identityquery.Service, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	flags, err := nativeDCFlags(request)
	if err != nil {
		return nil, nil, err
	}
	var fields [3]string
	for i := range fields {
		fields[i], err = protocol.NativeWinbindString(request.Data[i*fstringSize : (i+1)*fstringSize])
		if err != nil {
			return nil, nil, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
		}
	}
	selector := fields[0]
	info, err := service.Controller(ctx, selector)
	if err != nil {
		return nil, nil, fmt.Errorf("locate winbind domain controller: %w", err)
	}
	if domainErr := checkDomain(ctx, service, request.Domain, info.Domain); domainErr != nil {
		return nil, nil, domainErr
	}
	domain, err := service.DomainInfo(ctx, info.Domain)
	if err != nil {
		return nil, nil, fmt.Errorf("read located winbind domain metadata: %w", err)
	}
	if flags&dsIsFlatName != 0 && !strings.EqualFold(selector, domain.NetbiosName) ||
		flags&dsIsDNSName != 0 && !strings.EqualFold(selector, info.Domain) ||
		fields[1] != "" && !strings.EqualFold(fields[1], info.DomainGUID) ||
		fields[2] != "" && !strings.EqualFold(fields[2], info.ServerSite) {
		return nil, nil, queryError(identityquery.Unsupported, "requested DC domain/GUID/site is not available")
	}
	return nativeControllerReply(info)
}

func nativeControllerReply(info identityquery.ControllerInfo) ([]byte, []byte, error) {
	data := make([]byte, dsInfoReplySize)
	for _, field := range [...]struct {
		offset int
		value  string
	}{
		{dsInfoDCUncOffset, `\\` + info.Hostname},
		{dsInfoDCAddrOffset, `\\` + info.Address.String()},
		{dsInfoGUIDOffset, info.DomainGUID},
		{dsInfoDomainOffset, info.Domain},
		{dsInfoForestOffset, info.Forest},
		{dsInfoDCSiteOffset, info.ServerSite},
	} {
		if err := putString(data[field.offset:field.offset+fstringSize], field.value); err != nil {
			return nil, nil, err
		}
	}
	binary.LittleEndian.PutUint32(data[dsInfoAddrTypeOffset:], dsInetAddress)
	binary.LittleEndian.PutUint32(data[dsInfoFlagsOffset:], dsObservedFlags)
	return data, nil, nil
}
