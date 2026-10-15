package winbindquery

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func (r *Responder) metadata(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	switch command {
	case "DOMAIN_NAME", "NETBIOS_NAME":
		var name string
		var err error
		if command == "DOMAIN_NAME" {
			name, err = service.NetbiosName(ctx, request.Domain)
		} else {
			name, err = service.ComputerName(ctx, request.Domain)
		}
		if err != nil {
			return nil, nil, err
		}
		data := make([]byte, fstringSize)
		return data, nil, putString(data, name)
	case "DOMAIN_INFO":
		info, err := service.DomainDetails(ctx, request.Domain)
		if err != nil {
			return nil, nil, err
		}
		data := make([]byte, 3*fstringSize+3)
		for index, value := range []string{info.NetbiosName, info.DNSName, info.SID} {
			if err := putString(data[index*fstringSize:(index+1)*fstringSize], value); err != nil {
				return nil, nil, err
			}
		}
		for index, value := range []bool{info.NativeMode, info.ActiveDirectory, info.Primary} {
			if value {
				data[3*fstringSize+index] = 1
			}
		}
		return data, nil, nil
	}
	return nil, nil, queryError(identityquery.Unsupported, "unsupported native metadata query")
}
