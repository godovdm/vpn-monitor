//go:build !darwin

package netprobe

import (
	"fmt"
	"net"
	"syscall"
)

type syscallRawConn = syscall.RawConn

func bindInterfaceControl(ifaceName string) (func(network string, address string, c syscall.RawConn) error, error) {
	if _, err := net.InterfaceByName(ifaceName); err != nil {
		return nil, fmt.Errorf(
			"lookup interface %q: %w",
			ifaceName,
			err,
		)
	}

	return nil, nil
}
