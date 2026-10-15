//go:build !linux && !windows

package server

import (
	"errors"
	"net"
	"os"
)

func queryPeer(net.Conn) (QueryPeer, error) {
	return QueryPeer{}, errors.New("identity query peer credentials require Linux")
}

func validateQuerySocketOwner(os.FileInfo, *int, *int) error {
	return errors.New("identity query socket ownership requires Linux")
}

func validateActivatedStream(int) error {
	return errors.New("identity query activation requires Linux")
}

func bindQuerySocket(QueryEndpoint) (net.Listener, os.FileInfo, error) {
	return nil, nil, errors.New("identity query binding requires Linux")
}
