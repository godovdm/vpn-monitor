package host

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

// MacProbe implements HostProbe using standard macOS system interfaces and CLI tools.
type MacProbe struct{}

// NewMacProbe returns a HostProbe backed by macOS network APIs and utilities.
func NewMacProbe() *MacProbe {
	return &MacProbe{}
}

// Interfaces reads network interfaces and their IPv4/IPv6 addresses from the OS.
func (*MacProbe) Interfaces(_ context.Context) ([]Interface, error) {
	netIfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf(
			"list network interfaces: %w",
			err,
		)
	}

	result := make(
		[]Interface,
		0,
		len(netIfaces),
	)
	for _, ni := range netIfaces {
		addrs, err := ni.Addrs()
		if err != nil {
			continue
		}

		var ipv4 []string
		var ipv6 []string
		for _, a := range addrs {
			ip := extractIP(a)
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				ipv4 = append(
					ipv4,
					v4.String(),
				)
			} else {
				ipv6 = append(
					ipv6,
					ip.String(),
				)
			}
		}

		result = append(
			result,
			Interface{
				Name:       ni.Name,
				IPv4:       ipv4,
				IPv6:       ipv6,
				IsUp:       ni.Flags&net.FlagUp != 0,
				IsLoopback: ni.Flags&net.FlagLoopback != 0,
			},
		)
	}

	return result, nil
}

// DefaultRoute reads the current default IPv4 route via `route -n get default`.
func (p *MacProbe) DefaultRoute(ctx context.Context) (Route, error) {
	return p.RouteForHost(ctx, "default")
}

// RouteForHost queries the macOS routing table for a destination host, IPv4/IPv6 literal, or "default".
func (*MacProbe) RouteForHost(ctx context.Context, target string) (Route, error) {
	args := routeGetArgs(target)
	out, err := exec.CommandContext(
		ctx,
		"route",
		args...,
	).Output()
	if err != nil {
		return Route{
				Interface: "",
				Gateway:   "",
			}, fmt.Errorf(
				"route get %s: %w",
				target,
				err,
			)
	}

	return ParseRouteOutput(string(out)), nil
}

func routeGetArgs(target string) []string {
	trimmed := strings.TrimSpace(target)
	unbracketed := strings.TrimSuffix(
		strings.TrimPrefix(
			trimmed,
			"[",
		),
		"]",
	)
	if addr, err := netip.ParseAddr(unbracketed); err == nil && addr.Is6() {
		return []string{"-n", "get", "-inet6", unbracketed}
	}

	return []string{"-n", "get", target}
}

// DNSServers reads the system DNS servers via `scutil --dns`.
func (*MacProbe) DNSServers(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(
		ctx,
		"scutil",
		"--dns",
	).Output()
	if err != nil {
		return nil, fmt.Errorf(
			"scutil --dns: %w",
			err,
		)
	}

	return ParseScutilDNSOutput(string(out)), nil
}

// ProcessNames returns running process command paths via `ps -A -o comm=`.
func (*MacProbe) ProcessNames(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(
		ctx,
		"ps",
		"-A",
		"-o",
		"comm=",
	).Output()
	if err != nil {
		return nil, fmt.Errorf(
			"ps process list: %w",
			err,
		)
	}

	lines := strings.Split(
		string(out),
		"\n",
	)
	names := make(
		[]string,
		0,
		len(lines),
	)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			names = append(
				names,
				trimmed,
			)
		}
	}

	return names, nil
}

// ParseRouteOutput extracts interface and gateway from macOS `route -n get` output.
func ParseRouteOutput(output string) Route {
	var route Route
	for _, line := range strings.Split(
		output,
		"\n",
	) {
		trimmed := strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(
			trimmed,
			"interface:",
		); ok {
			route.Interface = strings.TrimSpace(val)
		} else if val, ok := strings.CutPrefix(
			trimmed,
			"gateway:",
		); ok {
			route.Gateway = strings.TrimSpace(val)
		}
	}

	return route
}

// ParseScutilDNSOutput extracts unique nameserver IPs from `scutil --dns` output.
func ParseScutilDNSOutput(output string) []string {
	var servers []string
	for _, line := range strings.Split(
		output,
		"\n",
	) {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(
			trimmed,
			"nameserver[",
		) {
			continue
		}
		_, val, ok := strings.Cut(
			trimmed,
			":",
		)
		if !ok {
			continue
		}
		ip := strings.TrimSpace(val)
		if ip == "" || slices.Contains(
			servers,
			ip,
		) {
			continue
		}
		servers = append(
			servers,
			ip,
		)
	}

	return servers
}

func extractIP(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}
