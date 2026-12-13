//go:build darwin

package netprobe

import (
	"fmt"
	"net"
	"strings"
	"syscall"
)

type syscallRawConn = syscall.RawConn

func bindInterfaceControl(ifaceName string) (func(network string, address string, c syscall.RawConn) error, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf(
			"lookup interface %q: %w",
			ifaceName,
			err,
		)
	}

	ifaceIdx := iface.Index
	return func(
		network string,
		_ string,
		c syscall.RawConn,
	) error {
		var sockErr error
		ctrlErr := c.Control(func(fd uintptr) {
			if strings.HasSuffix(
				network,
				"6",
			) {
				sockErr = syscall.SetsockoptInt(
					int(fd),
					syscall.IPPROTO_IPV6,
					syscall.IPV6_BOUND_IF,
					ifaceIdx,
				)
				return
			}

			sockErr = syscall.SetsockoptInt(
				int(fd),
				syscall.IPPROTO_IP,
				syscall.IP_BOUND_IF,
				ifaceIdx,
			)
		})
		if ctrlErr != nil {
			return ctrlErr
		}

		return sockErr
	}, nil
}
