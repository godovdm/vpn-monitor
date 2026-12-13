package host

import (
	"context"
	"time"
)

// VPNKind identifies the detected Local VPN product.
type VPNKind string

const (
	VPNKindNetBird VPNKind = "NetBird"
	VPNKindAmnezia VPNKind = "Amnezia"
	VPNKindUnknown VPNKind = "Unknown VPN"
)

// Interface describes a network interface on the local Mac host.
type Interface struct {
	Name       string   `json:"name"`
	IPv4       []string `json:"ipv4,omitempty"`
	IPv6       []string `json:"ipv6,omitempty"`
	IsUp       bool     `json:"is_up"`
	IsLoopback bool     `json:"is_loopback,omitempty"`
}

// LocalVPN describes an active VPN terminating on a utun* interface on the Mac.
type LocalVPN struct {
	Name      string  `json:"name"`
	Kind      VPNKind `json:"kind"`
	Interface string  `json:"interface"`
	IPv4      string  `json:"ipv4"`
}

// Route describes a routing table decision (interface and optional gateway).
type Route struct {
	Interface string `json:"interface"`
	Gateway   string `json:"gateway,omitempty"`
}

// Snapshot is a point-in-time view of the Mac host network layer.
type Snapshot struct {
	Interfaces   []Interface `json:"interfaces"`
	LocalVPNs    []LocalVPN  `json:"local_vpns"`
	DefaultRoute Route       `json:"default_route"`
	DNSServers   []string    `json:"dns_servers"`
	UpdatedAt    time.Time   `json:"updated_at"`
}

// HostProbe is the narrow OS boundary seam for inspecting macOS host networking.
type HostProbe interface {
	Interfaces(ctx context.Context) ([]Interface, error)
	DefaultRoute(ctx context.Context) (Route, error)
	DNSServers(ctx context.Context) ([]string, error)
	ProcessNames(ctx context.Context) ([]string, error)
	RouteForHost(ctx context.Context, host string) (Route, error)
}
